package nodequality

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestIPProviderAdaptersParsingAndDegradation(t *testing.T) {
	t.Run("ippure-full-and-fallback", func(t *testing.T) {
		body := []byte(`{"ip":"1.2.3.4","asn":13335,"asOrganization":"Cloudflare, Inc.","countryCode":"US","fraudScore":15,"isResidential":false,"isBroadcast":true,"isDataCenter":true}`)
		sig, code := parseIPPureIP(body, ipRequestContext{})
		if code != IPFailureNone || sig.Country != "US" || sig.ASN != "AS13335 Cloudflare, Inc." || sig.NetworkType != IPNetworkHosting || sig.Native == nil || *sig.Native != false || sig.RiskScore == nil || *sig.RiskScore != 15 || sig.Reputation == nil || *sig.Reputation != 85 || sig.Confidence != 0.80 {
			t.Fatalf("unexpected ippure parsed signal: %+v code=%s", sig, code)
		}

		// Fallback without fraudScore uses structural flags with lower confidence.
		noScore := []byte(`{"ip":"1.2.3.4","asn":"4766","asOrganization":"Korea Telecom","countryCode":"KR","isResidential":true,"isBroadcast":false}`)
		sig, code = parseIPPureIP(noScore, ipRequestContext{})
		if code != IPFailureNone || sig.NetworkType != IPNetworkResidential || sig.Native == nil || !*sig.Native || sig.Reputation == nil || *sig.Reputation != 85 || sig.Confidence != 0.45 {
			t.Fatalf("unexpected ippure fallback signal: %+v code=%s", sig, code)
		}
	})

	t.Run("proxycheck-risk-caps-and-ratelimit", func(t *testing.T) {
		body := []byte(`{"status":"ok","185.220.101.5":{"asn":"AS205100","provider":"F3 Netze","isocode":"DE","proxy":"yes","type":"TOR","risk":"40"}}`)
		sig, code := parseProxyCheckIP(body, ipRequestContext{ExitIP: "185.220.101.5"})
		if code != IPFailureNone || sig.IP != "185.220.101.5" || sig.Country != "DE" || sig.NetworkType != IPNetworkTor || sig.Reputation == nil || *sig.Reputation != 5 || sig.RiskScore == nil || *sig.RiskScore != 40 || sig.Confidence != 0.75 {
			t.Fatalf("unexpected proxycheck tor signal: %+v code=%s", sig, code)
		}

		denied := []byte(`{"status":"denied","message":"Your daily limit of 100 queries has been exhausted."}`)
		if _, code = parseProxyCheckIP(denied, ipRequestContext{ExitIP: "1.1.1.1"}); code != IPFailureRateLimited {
			t.Fatalf("expected rate_limited, got %s", code)
		}

		// Benign unlisted Business response drops confidence to 0.35 so it does not overpower ISP/datacenter classifiers.
		biz := []byte(`{"status":"ok","198.51.100.20":{"asn":"AS64500","provider":"Transit LLC","isocode":"SG","proxy":"no","type":"Business","risk":0}}`)
		sig, code = parseProxyCheckIP(biz, ipRequestContext{ExitIP: "198.51.100.20"})
		if code != IPFailureNone || sig.NetworkType != IPNetworkBusiness || sig.Reputation == nil || *sig.Reputation != 100 || sig.Confidence != 0.35 {
			t.Fatalf("unexpected proxycheck benign business signal: %+v code=%s", sig, code)
		}

		// Explicit Hosting caps reputation at 60 while keeping high confidence.
		host := []byte(`{"status":"ok","198.51.100.21":{"asn":"AS64501","provider":"Cloud VPS","isocode":"JP","proxy":"no","type":"Hosting","risk":0}}`)
		sig, code = parseProxyCheckIP(host, ipRequestContext{ExitIP: "198.51.100.21"})
		if code != IPFailureNone || sig.NetworkType != IPNetworkHosting || sig.Reputation == nil || *sig.Reputation != 60 || sig.Confidence != 0.75 {
			t.Fatalf("unexpected proxycheck hosting signal: %+v code=%s", sig, code)
		}

		// Explicit VPN caps reputation at 35 even if proxy field is omitted/no.
		vpn := []byte(`{"status":"ok","198.51.100.22":{"asn":"AS64502","provider":"VPN Corp","isocode":"DE","proxy":"no","type":"VPN","risk":20}}`)
		sig, code = parseProxyCheckIP(vpn, ipRequestContext{ExitIP: "198.51.100.22"})
		if code != IPFailureNone || sig.NetworkType != IPNetworkVPN || sig.Reputation == nil || *sig.Reputation != 35 || sig.Confidence != 0.75 {
			t.Fatalf("unexpected proxycheck vpn signal: %+v code=%s", sig, code)
		}
	})

	t.Run("ip-api-booleans-and-camelcase", func(t *testing.T) {
		for _, tc := range []struct {
			body     string
			wantType IPNetworkType
			wantRep  float64
		}{
			{`{"status":"success","query":"8.8.8.8","countryCode":"US","as":"AS15169 Google LLC","proxy":false,"hosting":true,"mobile":false}`, IPNetworkHosting, 50},
			{`{"status":"success","query":"8.8.8.8","countryCode":"JP","as":"AS2516 KDDI","proxy":false,"hosting":false,"mobile":true}`, IPNetworkMobile, 85},
			{`{"status":"success","query":"8.8.8.8","countryCode":"GB","as":"AS2856 BT","proxy":false,"hosting":false,"mobile":false}`, IPNetworkResidential, 82},
			{`{"status":"success","query":"8.8.8.8","countryCode":"DE","as":"AS9009 M247","proxy":true,"hosting":true,"mobile":false}`, IPNetworkProxy, 20},
		} {
			sig, code := parseIPAPIComIP([]byte(tc.body), ipRequestContext{})
			if code != IPFailureNone || sig.NetworkType != tc.wantType || sig.Reputation == nil || *sig.Reputation != tc.wantRep || sig.Confidence != 0.45 {
				t.Fatalf("ip-api(%s) got %+v code=%s", tc.body, sig, code)
			}
		}
	})

	t.Run("ipapi-is-full-and-anonymous-degradation", func(t *testing.T) {
		full := []byte(`{"ip":"203.0.113.9","is_datacenter":true,"is_proxy":false,"is_vpn":false,"is_tor":false,"is_abuser":false,"is_mobile":false,"location":{"country_code":"SG"},"company":{"name":"Example Cloud","type":"hosting","abuser_score":"0.25 (High)"},"asn":{"asn":64512,"org":"Example Cloud","type":"hosting","abuser_score":"0.10 (Elevated)"}}`)
		sig, code := parseIPAPIIsIP(full, ipRequestContext{})
		// Base hosting=55, penalty=min(30, 0.25*60)=15 => reputation=40
		if code != IPFailureNone || sig.Country != "SG" || sig.NetworkType != IPNetworkHosting || sig.Reputation == nil || *sig.Reputation != 40 || sig.Confidence != 0.85 {
			t.Fatalf("unexpected ipapi-is full signal: %+v code=%s", sig, code)
		}

		stripped := []byte(`{"ip":"203.0.113.9","location":{"country_code":"SG"},"asn":{"asn":64512,"org":"Example Cloud"}}`)
		sig, code = parseIPAPIIsIP(stripped, ipRequestContext{})
		if code != IPFailureNone || sig.Country != "SG" || sig.Reputation != nil || sig.Confidence != 0 {
			t.Fatalf("stripped anonymous ipapi-is must not fabricate reputation: %+v code=%s", sig, code)
		}
	})

	t.Run("scamalytics-json-api", func(t *testing.T) {
		body := []byte(`{"ip":"8.8.4.4","status":"ok","score":"78","risk":"high"}`)
		sig, code := parseScamalyticsIP(body, ipRequestContext{ExitIP: "8.8.4.4"})
		if code != IPFailureNone || sig.RiskScore == nil || *sig.RiskScore != 78 || sig.Reputation == nil || *sig.Reputation != 22 || sig.Confidence != 0.85 {
			t.Fatalf("unexpected scamalytics signal: %+v code=%s", sig, code)
		}
	})

	t.Run("ipinfo-free-vs-core", func(t *testing.T) {
		freeBody := []byte(`{"ip":"8.8.8.8","country":"US","org":"AS15169 Google LLC"}`)
		sig, code := parseIPInfoIP(freeBody, ipRequestContext{})
		if code != IPFailureNone || sig.Country != "US" || sig.Reputation != nil || sig.Confidence != 0 {
			t.Fatalf("free ipinfo must not fabricate reputation: %+v code=%s", sig, code)
		}

		coreBody := []byte(`{"ip":"8.8.8.8","country_code":"US","asn":"AS15169","as_name":"Google LLC","is_hosting":true,"is_anonymous":false}`)
		sig, code = parseIPInfoIP(coreBody, ipRequestContext{})
		if code != IPFailureNone || sig.NetworkType != IPNetworkHosting || sig.Reputation == nil || *sig.Reputation != 50 || sig.Confidence != 0.65 {
			t.Fatalf("core ipinfo parsed unexpectedly: %+v code=%s", sig, code)
		}
	})
}

func TestIPQueryDirectKeyIsolationTwoStageAndPlanRevision(t *testing.T) {
	// 1. IPChecks must not invalidate core PlanRevision.
	base := DefaultPlan()
	base.ProbeURL = "https://probe.example"
	revBefore := PlanRevision(base)
	base.IPChecks = BuiltinIPChecks()
	base.ExitIPURL = "https://custom-exit.example/ip"
	if PlanRevision(base) != revBefore {
		t.Fatal("IPChecks or ExitIPURL invalidated core PlanRevision")
	}

	// 2. CheckRevision must never depend on secret API key value.
	revNoKey := IPCheckRevision(IPCheck{Kind: IPProviderIPAPIIs, Direct: true})
	revKeyA := IPCheckRevision(IPCheck{Kind: IPProviderIPAPIIs, Direct: true, APIKey: "secret-a"})
	revKeyB := IPCheckRevision(IPCheck{Kind: IPProviderIPAPIIs, Direct: true, APIKey: "secret-b"})
	if revNoKey != revKeyA || revKeyA != revKeyB || len(revKeyA) != 16 {
		t.Fatalf("CheckRevision leaked key or unexpected length: %q %q %q", revNoKey, revKeyA, revKeyB)
	}

	// 3. Two-stage exit IP fallback + keyed direct isolation (key must NEVER hit proxyClient).
	var proxyHits, directHits atomic.Int64
	proxyClient := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		proxyHits.Add(1)
		if strings.Contains(r.URL.RawQuery, "secret-token") || strings.Contains(r.Header.Get("Authorization"), "secret-token") {
			t.Fatalf("API key leaked through proxy client: %s", r.URL.String())
		}
		switch r.URL.Host {
		case "exit.fail":
			return &http.Response{StatusCode: http.StatusServiceUnavailable, Header: make(http.Header), Body: io.NopCloser(strings.NewReader("down"))}, nil
		case "my.ippure.com":
			return jsonHTTPResponse(`{"ip":"203.0.113.42","countryCode":"JP","asn":2516,"asOrganization":"KDDI","fraudScore":10,"isResidential":true,"isBroadcast":false}`), nil
		case "ip-api.com":
			return &http.Response{StatusCode: http.StatusForbidden, Header: make(http.Header), Body: io.NopCloser(strings.NewReader("<title>Just a moment...</title><div class=\"cf-chl-widget\"></div>"))}, nil
		default:
			return &http.Response{StatusCode: http.StatusNotFound, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(""))}, nil
		}
	})}
	directClient := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		directHits.Add(1)
		if r.URL.Host != "api.ipapi.is" || r.URL.Query().Get("q") != "203.0.113.42" || r.URL.Query().Get("key") != "secret-token" {
			t.Fatalf("unexpected direct request: %s", r.URL.String())
		}
		return jsonHTTPResponse(`{"ip":"203.0.113.42","is_datacenter":false,"is_proxy":false,"is_vpn":false,"is_tor":false,"is_abuser":false,"is_mobile":false,"location":{"country_code":"JP"},"company":{"name":"KDDI","type":"isp","abuser_score":"0.0001 (Very Low)"}}`), nil
	})}

	p := DefaultPlan()
	p.ProbeURL = "https://probe.example"
	p.ExitIPURL = "https://exit.fail/ip"
	p.DirectHTTPClient = directClient
	p.IPChecks = map[string]IPCheck{
		"ippure":   {Kind: IPProviderIPPure},
		"ipapi-is": {Kind: IPProviderIPAPIIs, APIKey: "secret-token"},
		"ip-api":   {Kind: IPProviderIPAPI},
	}
	if err := ValidatePlan(p); err != nil {
		t.Fatalf("ValidatePlan failed: %v", err)
	}

	results := queryIP(context.Background(), proxyClient, p)
	if len(results) != 3 || directHits.Load() != 1 || proxyHits.Load() != 3 {
		t.Fatalf("unexpected results/hits: results=%+v proxy=%d direct=%d", results, proxyHits.Load(), directHits.Load())
	}
	byName := map[string]IPResult{}
	for _, r := range results {
		byName[r.Provider] = r
	}
	if byName["ippure"].Status != Pass || byName["ippure"].Country != "JP" || byName["ippure"].Native == nil || !*byName["ippure"].Native {
		t.Fatalf("unexpected ippure result: %+v", byName["ippure"])
	}
	if byName["ipapi-is"].Status != Pass || byName["ipapi-is"].Kind != IPProviderIPAPIIs || byName["ipapi-is"].Reputation == nil || *byName["ipapi-is"].Reputation < 80 {
		t.Fatalf("unexpected ipapi-is direct result: %+v", byName["ipapi-is"])
	}
	if byName["ip-api"].Status != Unknown || byName["ip-api"].FailureCode != IPFailureChallenge {
		t.Fatalf("expected challenge failure code for CF-blocked ip-api, got %+v", byName["ip-api"])
	}

	// 4. Compactness check: full Report with 3 rich IPResults + 3 AI streams must stay well below 4KiB.
	now := time.Now().UTC()
	rep := Report{
		SchemaVersion:      2,
		MetricVersion:      MetricVersion,
		NodeKey:            strings.Repeat("a", 64),
		EvaluationRevision: strings.Repeat("b", 64),
		WorkerID:           "ali",
		Environment:        "cloud",
		Core:               "mihomo",
		CoreVersion:        "1.19.0",
		Profile:            "ai",
		Status:             Pass,
		GeneralStatus:      Pass,
		MeasuredAt:         now,
		CompletedAt:        now,
		GeneralMeasuredAt:  now,
		FreshUntil:         now.Add(6 * time.Hour),
		Streams: []StreamResult{
			{Protocol: "h1", Status: Pass, MeasuredAt: now, Duration: 180 * time.Second, Frames: 160, IdleMarkerSeen: true, ResumeObserved: true},
			{Protocol: "h2", Status: Pass, MeasuredAt: now, Duration: 180 * time.Second, Frames: 160, IdleMarkerSeen: true, ResumeObserved: true},
			{Protocol: "websocket", Status: Pass, MeasuredAt: now, Duration: 180 * time.Second, Frames: 160, IdleMarkerSeen: true, ResumeObserved: true},
		},
		IP: results,
	}
	raw, err := json.Marshal(rep)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) >= 3200 {
		t.Fatalf("report JSON too close to 4KiB wire limit: %d bytes", len(raw))
	}
}

func TestIPCheckValidationGuards(t *testing.T) {
	p := DefaultPlan()
	p.ProbeURL = "https://probe.example"
	p.IPChecks = map[string]IPCheck{
		"a": {Kind: IPProviderIPPure, Direct: true},
	}
	if err := ValidatePlan(p); err == nil {
		t.Fatal("expected direct ippure without {ip} URL to fail validation")
	}

	p.IPChecks = map[string]IPCheck{
		"a": {Kind: IPProviderIPAPIIs, APIKeyEnv: "BAD-ENV-NAME"},
	}
	if err := ValidatePlan(p); err == nil {
		t.Fatal("expected invalid env var name to fail validation")
	}

	p.IPChecks = map[string]IPCheck{
		"a": {Kind: IPProviderIPPure},
		"b": {Kind: IPProviderProxyCheck},
		"c": {Kind: IPProviderIPAPI},
		"d": {Kind: IPProviderIPInfo},
	}
	if err := ValidatePlan(p); err == nil {
		t.Fatal("expected >3 IP checks to fail validation")
	}

	p.IPChecks = map[string]IPCheck{
		"scam": {Kind: IPProviderScamalytics, URL: "https://api11.scamalytics.com/v3/user/?ip={ip}", APIKeyEnv: "SCAMALYTICS_KEY"},
	}
	if err := ValidatePlan(p); err != nil {
		t.Fatalf("valid scamalytics direct check with env var failed validation: %v", err)
	}
}

func TestSummarizeIPEdgeGuardsAndCaps(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	future := now.Add(24 * time.Hour)

	// Invalid +Inf confidence must never hijack network type or produce NaN.
	s := SummarizeIP([]IPResult{
		{Provider: "bad", Status: Pass, MeasuredAt: now, ExpiresAt: future, NetworkType: IPNetworkTor, Reputation: new(1.0), Confidence: 99},
		{Provider: "ippure", Status: Pass, MeasuredAt: now, ExpiresAt: future, NetworkType: IPNetworkResidential, Native: new(true), Reputation: new(92.0), Confidence: 0.80},
	}, now)
	if s.NetworkType != IPNetworkResidential || s.Tier != IPTierPristine || s.Preference < 80 {
		t.Fatalf("unexpected summary with out-of-range confidence: %+v", s)
	}

	// Zero clock allows summarizing fresh reports without ExpiresAt while still enforcing caps.
	s2 := SummarizeIP([]IPResult{
		{Provider: "ippure", Status: Pass, NetworkType: IPNetworkHosting, Native: new(false), Reputation: new(95.0), Confidence: 0.80},
	}, time.Time{})
	if s2.Preference != 69 || s2.Tier != IPTierClean {
		t.Fatalf("unexpected broadcast hosting cap summary: %+v", s2)
	}
}
