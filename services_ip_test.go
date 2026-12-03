package nodequality

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xiecang/node-quality/v2/codec"
	"github.com/xiecang/node-quality/v2/engine"
	"github.com/xiecang/node-quality/v2/probe"
)

func TestOptionalServicesAndRevisions(t *testing.T) {
	for _, tc := range []struct {
		status int
		body   string
		want   Status
	}{
		{403, `{"cf_details":"Request is not allowed. Please try again later."}`, Pass},
		{200, "hello", Unknown},
		{403, "You may be connected to a disallowed ISP", Fail},
		{200, "verify you are human", Unknown},
		{200, "unsupported_country", Fail},
	} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(tc.status)
			_, _ = w.Write([]byte(tc.body))
		}))
		check := ServiceCheck{Kind: "openai-mobile", URL: server.URL}
		got := checkOptionalService(context.Background(), server.Client(), check, time.Second)
		server.Close()
		if got.Status != tc.want || got.CheckRevision != ServiceCheckRevision(check) {
			t.Fatal(got, tc)
		}
	}

	for _, tc := range []struct {
		status int
		body   string
		want   Status
	}{
		{401, `{"type":"error","error":{"type":"authentication_error","message":"x-api-key header is required"}}`, Pass},
		{403, `{"type":"error","error":{"type":"forbidden","message":"Request not allowed"}}`, Fail},
		{403, "<title>Just a moment...</title>", Unknown},
		{200, "{}", Unknown},
	} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(tc.status)
			_, _ = w.Write([]byte(tc.body))
		}))
		check := ServiceCheck{Kind: "anthropic", URL: server.URL}
		got := checkOptionalService(context.Background(), server.Client(), check, time.Second)
		server.Close()
		if got.Status != tc.want {
			t.Fatal(got, tc)
		}
	}

	p := DefaultPlan()
	before := PlanRevision(p)
	p.ServiceChecks = map[string]ServiceCheck{"Custom": {Kind: "http", URL: "https://example.com"}}
	if PlanRevision(p) != before {
		t.Fatal("ServiceChecks invalidated core PlanRevision")
	}

	for _, core := range []engine.Core{engine.Mihomo, engine.SingBox} {
		t.Run(string(core), func(t *testing.T) {
			var downloads, services atomic.Int64
			base := probe.Handler(probe.Options{})
			p, n, server := auditSetup(t, core, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if strings.HasSuffix(r.URL.Path, "/download") {
					downloads.Add(1)
				}
				if r.URL.Path == "/service" {
					services.Add(1)
					_, _ = w.Write([]byte("OK"))
					return
				}
				base.ServeHTTP(w, r)
			}))
			p.Profile = "availability"
			reports, err := Evaluate(context.Background(), []codec.Node{n}, p, NewBudget(0))
			if err != nil || len(reports) != 1 || reports[0].Status != Pass || reports[0].GeneralStatus == Pass || len(reports[0].IP) > 0 || len(reports[0].Services) > 0 || downloads.Load() != 0 {
				t.Fatal(reports, err)
			}
			p.Profile = "services"
			p.ServiceChecks = map[string]ServiceCheck{"test": {Kind: "http", URL: server.URL + "/service"}}
			for i := 0; i < 3; i++ {
				reports, err = Evaluate(context.Background(), []codec.Node{n}, p, NewBudget(0))
				if err != nil || reports[0].Services["test"].Status != Pass || downloads.Load() != 0 {
					t.Fatal(reports, err)
				}
				p.ServiceEvidence = map[string]map[string]ServiceResult{n.Key: reports[0].Services}
			}
			if services.Load() != 1 {
				t.Fatal("fresh service cache was ignored", services.Load())
			}
			p.ServiceChecks["test"] = ServiceCheck{Kind: "http", URL: server.URL + "/service?v=2"}
			if _, err = Evaluate(context.Background(), []codec.Node{n}, p, NewBudget(0)); err != nil || services.Load() != 2 {
				t.Fatal("changed service definition reused", services.Load(), err)
			}
		})
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func jsonHTTPResponse(body string) *http.Response {
	return &http.Response{
		StatusCode: http.StatusOK,
		Header:     make(http.Header),
		Body:       io.NopCloser(strings.NewReader(body)),
	}
}

func TestIPCacheKeyOrderingAndDualStackConflictHandling(t *testing.T) {
	var requests atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/exit" {
			requests.Add(1)
		}
		_, _ = w.Write([]byte(`{"ip":"8.8.8.8","country_code":"US"}`))
	}))
	defer server.Close()

	p := DefaultPlan()
	p.ExitIPURL = server.URL + "/exit"
	p.IPProviders = map[string]string{"same": server.URL + "/first"}
	p.ProbeTimeout = time.Second
	cache := map[IPCacheKey]IPResult{}
	p.SaveIP = func(_ context.Context, r IPResult) error {
		cache[IPCacheKey{IP: r.IP, Family: r.Family, Provider: r.Provider, CheckRevision: r.CheckRevision}] = r
		return nil
	}
	p.LookupIP = func(_ context.Context, key IPCacheKey) (IPResult, bool, error) {
		r, ok := cache[key]
		return r, ok, nil
	}
	first := queryIP(context.Background(), server.Client(), p)
	second := queryIP(context.Background(), server.Client(), p)
	if len(first) != 1 || first[0].Status != Pass || len(second) != 1 || requests.Load() != 1 || !first[0].MeasuredAt.Equal(second[0].MeasuredAt) {
		t.Fatal(first, second, requests.Load())
	}
	p.IPProviders["same"] = server.URL + "/second"
	third := queryIP(context.Background(), server.Client(), p)
	if requests.Load() != 2 || third[0].CheckRevision == first[0].CheckRevision {
		t.Fatal("provider URL reused stale cache", third, requests.Load())
	}

	// Deterministic provider ordering & dual-stack validation.
	dualClient := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		switch r.URL.Host {
		case "exit.example":
			return jsonHTTPResponse(`{"ip":"8.8.8.8"}`), nil
		case "v4.example":
			return jsonHTTPResponse(`{"ip":"8.8.8.8","country_code":"US"}`), nil
		case "v6.example":
			return jsonHTTPResponse(`{"ip":"2606:4700:4700::1111","country_code":"US"}`), nil
		default:
			return &http.Response{StatusCode: http.StatusNotFound, Body: io.NopCloser(strings.NewReader(""))}, nil
		}
	})}
	pDual := DefaultPlan()
	pDual.ExitIPURL = "https://exit.example/ip"
	pDual.IPProviders = map[string]string{
		"z_v6": "https://v6.example/json",
		"a_v4": "https://v4.example/json/{ip}",
	}
	var savedDual []IPResult
	pDual.SaveIP = func(_ context.Context, r IPResult) error {
		savedDual = append(savedDual, r)
		return nil
	}
	dualResults := queryIP(context.Background(), dualClient, pDual)
	if len(dualResults) != 2 || dualResults[0].Provider != "a_v4" || dualResults[1].Provider != "z_v6" || len(savedDual) != 2 {
		t.Fatalf("expected sorted dual-stack results, got %+v", dualResults)
	}

	// Same-family conflict must mark Conflict=true and skip SaveIP.
	conflictClient := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.Host == "a.example" {
			return jsonHTTPResponse(`{"ip":"8.8.8.8","country_code":"US"}`), nil
		}
		return jsonHTTPResponse(`{"ip":"1.1.1.1","country_code":"AU"}`), nil
	})}
	pConflict := DefaultPlan()
	pConflict.ExitIPURL = ""
	pConflict.IPProviders = map[string]string{"a": "https://a.example/json", "b": "https://b.example/json"}
	var savedConflicts int
	pConflict.SaveIP = func(_ context.Context, _ IPResult) error { savedConflicts++; return nil }
	conflictResults := queryIP(context.Background(), conflictClient, pConflict)
	if savedConflicts != 0 || !conflictResults[0].Conflict || conflictResults[0].Status != Unknown {
		t.Fatalf("expected conflict without SaveIP, got %+v saved=%d", conflictResults, savedConflicts)
	}
}

func TestBuiltinUnlockCheckersAndCallerDrivenCaching(t *testing.T) {
	if kinds := ServiceCheckKinds(); len(kinds) != 17 {
		t.Fatalf("expected 17 service kinds, got %d: %v", len(kinds), kinds)
	}
	if builtins := BuiltinUnlockChecks(); len(builtins) != 17 {
		t.Fatalf("expected 17 builtin unlock checks, got %d", len(builtins))
	}

	// Verify built-in kinds validate with empty URL while http/openai-mobile require URL.
	pValid := DefaultPlan()
	pValid.Profile = "services"
	pValid.ServiceChecks = BuiltinUnlockChecks()
	if err := ValidatePlan(pValid); err != nil {
		t.Fatalf("builtin unlock checks failed ValidatePlan: %v", err)
	}
	for _, needURL := range []ServiceKind{ServiceHTTP, ServiceOpenAIMobile} {
		pBad := DefaultPlan()
		pBad.Profile = ProfileServices
		pBad.ServiceChecks = map[string]ServiceCheck{"bad": {Kind: needURL}}
		if err := ValidatePlan(pBad); err == nil {
			t.Fatalf("expected kind %q without URL to fail validation", needURL)
		}
	}

	// 1. OpenAI Web
	t.Run("openai-web", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/cdn-cgi/trace" {
				_, _ = w.Write([]byte("fl=1\nloc=JP\n"))
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"ok":true}`))
		}))
		defer srv.Close()
		res := CheckService(context.Background(), srv.Client(), ServiceCheck{Kind: "openai-web", URL: srv.URL}, time.Second)
		if res.Status != Pass || res.Region != "JP" || res.MeasuredAt.IsZero() {
			t.Fatalf("unexpected openai-web pass: %+v", res)
		}

		srvBlock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/cdn-cgi/trace" {
				_, _ = w.Write([]byte("loc=CN\n"))
				return
			}
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":"unsupported_country"}`))
		}))
		defer srvBlock.Close()
		res = CheckService(context.Background(), srvBlock.Client(), ServiceCheck{Kind: "openai-web", URL: srvBlock.URL}, time.Second)
		if res.Status != Fail || res.Region != "CN" || res.FailureCode != "service_region_blocked" {
			t.Fatalf("unexpected openai-web block: %+v", res)
		}
	})

	// 2. Claude Web
	t.Run("claude", func(t *testing.T) {
		for _, tc := range []struct {
			body       string
			wantStatus Status
			wantRegion string
		}{
			{"loc=US\n", Pass, "US"},
			{"loc=HK\n", Fail, "HK"},
			{"invalid", Unknown, ""},
		} {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = w.Write([]byte(tc.body))
			}))
			res := CheckService(context.Background(), srv.Client(), ServiceCheck{Kind: "claude", URL: srv.URL}, time.Second)
			srv.Close()
			if res.Status != tc.wantStatus || res.Region != tc.wantRegion {
				t.Fatalf("claude(%q) got %+v want %s/%s", tc.body, res, tc.wantStatus, tc.wantRegion)
			}
		}
	})

	// 3. Gemini (including >64KiB HTML body)
	t.Run("gemini", func(t *testing.T) {
		padding := strings.Repeat("x", 90<<10)
		srvPass := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(padding + `,2,1,200,"USA"`))
		}))
		defer srvPass.Close()
		res := CheckService(context.Background(), srvPass.Client(), ServiceCheck{Kind: "gemini", URL: srvPass.URL}, time.Second)
		if res.Status != Pass || res.Region != "US" {
			t.Fatalf("gemini pass failed: %+v", res)
		}

		srvBlock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(padding + `,2,1,200,"HKG"`))
		}))
		defer srvBlock.Close()
		res = CheckService(context.Background(), srvBlock.Client(), ServiceCheck{Kind: "gemini", URL: srvBlock.URL}, time.Second)
		if res.Status != Fail || res.Region != "HK" {
			t.Fatalf("gemini block failed: %+v", res)
		}
	})

	// 4. Muse AI
	t.Run("muse-ai", func(t *testing.T) {
		srvOK := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte("<html>Muse AI</html>"))
		}))
		defer srvOK.Close()
		if res := CheckService(context.Background(), srvOK.Client(), ServiceCheck{Kind: "muse-ai", URL: srvOK.URL}, time.Second); res.Status != Pass {
			t.Fatalf("muse pass failed: %+v", res)
		}
		srvRisky := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte("Sorry, something went wrong"))
		}))
		defer srvRisky.Close()
		if res := CheckService(context.Background(), srvRisky.Client(), ServiceCheck{Kind: "muse-ai", URL: srvRisky.URL}, time.Second); res.Status != Unknown || res.Detail != "risky" {
			t.Fatalf("muse risky failed: %+v", res)
		}
	})

	// 5. YouTube Premium (including >64KiB HTML body)
	t.Run("youtube-premium", func(t *testing.T) {
		pad := strings.Repeat("a", 80<<10)
		srvOK := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(pad + `{"GL":"SG"} YouTube Premium ad-free`))
		}))
		defer srvOK.Close()
		if res := CheckService(context.Background(), srvOK.Client(), ServiceCheck{Kind: "youtube-premium", URL: srvOK.URL}, time.Second); res.Status != Pass || res.Region != "SG" {
			t.Fatalf("yt pass failed: %+v", res)
		}
		srvBlock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(`{"countryCode":"CN"} YouTube Premium is not available in your country`))
		}))
		defer srvBlock.Close()
		if res := CheckService(context.Background(), srvBlock.Client(), ServiceCheck{Kind: "youtube-premium", URL: srvBlock.URL}, time.Second); res.Status != Fail || res.Region != "CN" {
			t.Fatalf("yt block failed: %+v", res)
		}
	})

	// 6. Netflix (fast.com full, title fallback full, originals_only, blocked)
	t.Run("netflix", func(t *testing.T) {
		srvFast := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(`{"targets":[{"location":{"country":"JP"}}]}`))
		}))
		defer srvFast.Close()
		if res := CheckService(context.Background(), srvFast.Client(), ServiceCheck{Kind: "netflix", URL: srvFast.URL}, time.Second); res.Status != Pass || res.Region != "JP" || res.Detail != "full" {
			t.Fatalf("netflix fast pass failed: %+v", res)
		}

		srvOrig := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasPrefix(r.URL.Path, "/netflix/") {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			w.WriteHeader(http.StatusNotFound)
		}))
		defer srvOrig.Close()
		if res := CheckService(context.Background(), srvOrig.Client(), ServiceCheck{Kind: "netflix", URL: srvOrig.URL}, time.Second); res.Status != Pass || res.Detail != "originals_only" {
			t.Fatalf("netflix originals_only failed: %+v", res)
		}

		srvTitles := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/title/81280792":
				w.WriteHeader(http.StatusOK)
			case "/title/70143836":
				w.WriteHeader(http.StatusNotFound)
			case "/title/80018499":
				w.Header().Set("Location", "https://www.netflix.com/sg-en/title/80018499")
				w.WriteHeader(http.StatusFound)
			default:
				w.WriteHeader(http.StatusBadGateway)
			}
		}))
		defer srvTitles.Close()
		if res := CheckService(context.Background(), srvTitles.Client(), ServiceCheck{Kind: "netflix", URL: srvTitles.URL}, time.Second); res.Status != Pass || res.Detail != "full" || res.Region != "SG" {
			t.Fatalf("netflix titles fallback failed: %+v", res)
		}
	})

	// 7. Disney+ (full, soon, home fallback)
	t.Run("disney-plus", func(t *testing.T) {
		mkDisney := func(gqlStatus int, gqlBody, homeBody string) *httptest.Server {
			return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/devices":
					_, _ = w.Write([]byte(`{"assertion":"assert-1"}`))
				case "/token":
					_, _ = w.Write([]byte(`{"refresh_token":"rt-1"}`))
				case "/availability":
					w.WriteHeader(http.StatusOK)
				case "/graph/v1/device/graphql":
					w.WriteHeader(gqlStatus)
					_, _ = w.Write([]byte(gqlBody))
				case "/home":
					_, _ = w.Write([]byte(homeBody))
				}
			}))
		}
		srvFull := mkDisney(200, `{"extensions":{"sdk":{"session":{"location":{"countryCode":"US"},"inSupportedLocation":true}}}}`, "")
		defer srvFull.Close()
		if res := CheckService(context.Background(), srvFull.Client(), ServiceCheck{Kind: "disney-plus", URL: srvFull.URL}, time.Second); res.Status != Pass || res.Region != "US" || res.Detail != "full" {
			t.Fatalf("disney full failed: %+v", res)
		}
		srvSoon := mkDisney(200, `{"extensions":{"sdk":{"session":{"location":{"countryCode":"VN"},"inSupportedLocation":false}}}}`, "")
		defer srvSoon.Close()
		if res := CheckService(context.Background(), srvSoon.Client(), ServiceCheck{Kind: "disney-plus", URL: srvSoon.URL}, time.Second); res.Status != Fail || res.Region != "VN" || res.Detail != "soon" {
			t.Fatalf("disney soon failed: %+v", res)
		}
		srvFallback := mkDisney(500, "", `{"region":"GB"}`)
		defer srvFallback.Close()
		if res := CheckService(context.Background(), srvFallback.Client(), ServiceCheck{Kind: "disney-plus", URL: srvFallback.URL}, time.Second); res.Status != Pass || res.Region != "GB" || res.Detail != "main_page" {
			t.Fatalf("disney fallback failed: %+v", res)
		}
	})

	// 8. Prime Video
	t.Run("prime-video", func(t *testing.T) {
		srvOK := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(`{"currentTerritory":"DE"}`))
		}))
		defer srvOK.Close()
		if res := CheckService(context.Background(), srvOK.Client(), ServiceCheck{Kind: "prime-video", URL: srvOK.URL}, time.Second); res.Status != Pass || res.Region != "DE" {
			t.Fatalf("prime pass failed: %+v", res)
		}
		srvBlock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(`isServiceRestricted`))
		}))
		defer srvBlock.Close()
		if res := CheckService(context.Background(), srvBlock.Client(), ServiceCheck{Kind: "prime-video", URL: srvBlock.URL}, time.Second); res.Status != Fail {
			t.Fatalf("prime block failed: %+v", res)
		}
	})

	// 9. Spotify
	t.Run("spotify", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/" {
				http.Redirect(w, r, "/jp-en/premium/", http.StatusFound)
				return
			}
			_, _ = w.Write([]byte(`ok`))
		}))
		defer srv.Close()
		if res := CheckService(context.Background(), srv.Client(), ServiceCheck{Kind: "spotify", URL: srv.URL}, time.Second); res.Status != Pass || res.Region != "JP" {
			t.Fatalf("spotify failed: %+v", res)
		}
	})

	// 10. TikTok
	t.Run("tiktok", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/cdn-cgi/trace" {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			_, _ = w.Write([]byte(`{"region":"US"}`))
		}))
		defer srv.Close()
		if res := CheckService(context.Background(), srv.Client(), ServiceCheck{Kind: "tiktok", URL: srv.URL}, time.Second); res.Status != Pass || res.Region != "US" {
			t.Fatalf("tiktok failed: %+v", res)
		}
	})

	// 11. Bahamut
	t.Run("bahamut", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/ajax/getdeviceid.php":
				_, _ = w.Write([]byte(`{"deviceid":"dev-1"}`))
			case "/ajax/token.php":
				_, _ = w.Write([]byte(`{"animeSn":37783}`))
			default:
				_, _ = w.Write([]byte(`<div data-geo="TW"></div>`))
			}
		}))
		defer srv.Close()
		if res := CheckService(context.Background(), srv.Client(), ServiceCheck{Kind: "bahamut", URL: srv.URL}, time.Second); res.Status != Pass || res.Region != "TW" {
			t.Fatalf("bahamut failed: %+v", res)
		}
	})

	// 12 & 13. Bilibili CN & HKTW
	t.Run("bilibili", func(t *testing.T) {
		srvOK := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(`{"code":0}`))
		}))
		defer srvOK.Close()
		if res := CheckService(context.Background(), srvOK.Client(), ServiceCheck{Kind: "bilibili-cn", URL: srvOK.URL}, time.Second); res.Status != Pass || res.Region != "CN" {
			t.Fatalf("bilibili-cn pass failed: %+v", res)
		}
		srvBlock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(`{"code":-10403}`))
		}))
		defer srvBlock.Close()
		if res := CheckService(context.Background(), srvBlock.Client(), ServiceCheck{Kind: "bilibili-hk-tw", URL: srvBlock.URL}, time.Second); res.Status != Fail {
			t.Fatalf("bilibili-hk-tw block failed: %+v", res)
		}
	})

	// 14. 4-way concurrency and caller-driven vs ServiceCacheTTL caching
	t.Run("concurrency-and-cache-ttl", func(t *testing.T) {
		var hits atomic.Int64
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			time.Sleep(80 * time.Millisecond)
			_, _ = w.Write([]byte("OK"))
		}))
		defer srv.Close()

		node, err := codec.NewNode(map[string]any{"type": "direct", "name": "d"}, codec.ClashYAML)
		if err != nil {
			t.Fatal(err)
		}
		p := DefaultPlan()
		p.Profile = "services"
		p.ServiceChecks = map[string]ServiceCheck{
			"s1": {Kind: "http", URL: srv.URL + "/1"},
			"s2": {Kind: "http", URL: srv.URL + "/2"},
			"s3": {Kind: "http", URL: srv.URL + "/3"},
			"s4": {Kind: "http", URL: srv.URL + "/4"},
		}
		started := time.Now()
		reports, err := Evaluate(context.Background(), []codec.Node{node}, p, NewBudget(0))
		elapsed := time.Since(started)
		if err != nil || len(reports) != 1 || hits.Load() != 4 {
			t.Fatalf("services evaluate failed: err=%v hits=%d", err, hits.Load())
		}
		if elapsed > 240*time.Millisecond {
			t.Fatalf("expected 4-way parallel service execution (<240ms), took %s", elapsed)
		}
		// With ServiceCacheTTL == 0, FreshUntil stays zero (caller owns expiry) and old evidence is still trusted if caller supplies it.
		if !reports[0].FreshUntil.IsZero() {
			t.Fatalf("expected zero FreshUntil when ServiceCacheTTL==0, got %s", reports[0].FreshUntil)
		}
		aged := make(map[string]ServiceResult, len(reports[0].Services))
		for k, v := range reports[0].Services {
			v.MeasuredAt = time.Now().Add(-10 * time.Hour)
			aged[k] = v
		}
		p.ServiceEvidence = map[string]map[string]ServiceResult{node.Key: aged}
		if _, err := Evaluate(context.Background(), []codec.Node{node}, p, NewBudget(0)); err != nil || hits.Load() != 4 {
			t.Fatalf("caller-filtered evidence with ServiceCacheTTL==0 should be reused: err=%v hits=%d", err, hits.Load())
		}
		// With ServiceCacheTTL > 0, expired evidence is re-probed and FreshUntil is populated.
		p.ServiceCacheTTL = time.Hour
		reports, err = Evaluate(context.Background(), []codec.Node{node}, p, NewBudget(0))
		if err != nil || hits.Load() != 8 || reports[0].FreshUntil.IsZero() {
			t.Fatalf("expired evidence with ServiceCacheTTL>0 should re-probe: err=%v hits=%d fresh=%v", err, hits.Load(), reports[0].FreshUntil)
		}
	})

	t.Run("services-profile-optional-ip-checks", func(t *testing.T) {
		var ipHits atomic.Int64
		ipSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ipHits.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ip":"203.0.113.10","country_code":"JP","network_type":"residential","native":true,"reputation":92,"confidence":0.8}`))
		}))
		defer ipSrv.Close()
		svcSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
		defer svcSrv.Close()

		node, err := codec.NewNode(map[string]any{"name": "direct-svc-ip", "type": "direct"}, codec.ClashYAML)
		if err != nil {
			t.Fatal(err)
		}
		p := DefaultPlan()
		p.Profile = ProfileServices
		p.ServiceChecks = map[string]ServiceCheck{"Custom": {Kind: ServiceHTTP, URL: svcSrv.URL}}
		p.ExitIPURL = ""
		p.IPChecks = map[string]IPCheck{"custom-ip": {Kind: IPProviderJSON, URL: ipSrv.URL}}

		reports, err := Evaluate(t.Context(), []codec.Node{node}, p, NewBudget(0))
		if err != nil || len(reports) != 1 {
			t.Fatalf("Evaluate services+IPChecks failed: err=%v len=%d", err, len(reports))
		}
		if ipHits.Load() != 1 || len(reports[0].IP) != 1 || reports[0].IP[0].Status != Pass || reports[0].IP[0].Country != "JP" {
			t.Fatalf("expected IPChecks to run in ProfileServices: hits=%d ip=%+v", ipHits.Load(), reports[0].IP)
		}
	})
}
