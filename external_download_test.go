package nodequality

import (
	"bytes"
	"crypto/tls"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xiecang/node-quality/v2/codec"
	"github.com/xiecang/node-quality/v2/engine"
	"github.com/xiecang/node-quality/v2/probe"
)

func TestExternalDownloadRangeAndRedirect(t *testing.T) {
	var probeDownloads atomic.Int64
	probeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v2/probe/download" {
			probeDownloads.Add(1)
		}
		probe.Handler(probe.Options{Token: "secret-probe-token"}).ServeHTTP(w, r)
	}))
	defer probeSrv.Close()

	asset := bytes.Repeat([]byte("0123456789abcdef"), 8192) // 128 KiB
	var mu sync.Mutex
	var gotRanges []string
	var sawAuth bool
	cdnSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		if r.Header.Get("Authorization") != "" {
			sawAuth = true
		}
		rng := r.Header.Get("Range")
		gotRanges = append(gotRanges, rng)
		mu.Unlock()
		if r.Header.Get("Accept-Encoding") != "identity" {
			http.Error(w, "missing identity accept-encoding", http.StatusBadRequest)
			return
		}
		spec, ok := strings.CutPrefix(rng, "bytes=")
		if !ok {
			http.Error(w, "missing range", http.StatusBadRequest)
			return
		}
		startStr, endStr, ok := strings.Cut(spec, "-")
		if !ok {
			http.Error(w, "bad range", http.StatusBadRequest)
			return
		}
		start, err1 := strconv.Atoi(startStr)
		end, err2 := strconv.Atoi(endStr)
		if err1 != nil || err2 != nil || start < 0 || end >= len(asset) || end < start {
			http.Error(w, "range out of bounds", http.StatusRequestedRangeNotSatisfiable)
			return
		}
		slice := asset[start : end+1]
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, end, len(asset)))
		w.Header().Set("Content-Length", strconv.Itoa(len(slice)))
		w.WriteHeader(http.StatusPartialContent)
		_, _ = w.Write(slice)
	}))
	defer cdnSrv.Close()

	// Simulate github.com/releases/download 302 redirect to CDN asset URL.
	redirectSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		if r.Header.Get("Authorization") != "" {
			sawAuth = true
		}
		mu.Unlock()
		http.Redirect(w, r, cdnSrv.URL+"/asset.7z?sig=abc", http.StatusFound)
	}))
	defer redirectSrv.Close()

	plan := DefaultPlan()
	plan.Core = engine.Mihomo
	plan.Profile = ProfileGeneral
	plan.ProbeURL = probeSrv.URL
	plan.ProbeToken = "secret-probe-token"
	plan.DownloadURL = redirectSrv.URL + "/releases/download/v1/file.7z"
	plan.DownloadBytes = 64 << 10
	plan.DownloadConcurrency = 2
	plan.SampleWindow = 5 * time.Second
	plan.ProbeTimeout = 2 * time.Second
	plan.IPChecks = nil
	plan.IPProviders = nil

	node := codec.Node{Key: "ext-dl-node"}
	report := evaluateNode(t.Context(), node, nil, plan, NewBudget(0, 2), true)
	if report.Status != Pass || report.GeneralStatus != Pass {
		t.Fatalf("expected pass, got status=%s origin=%s code=%s", report.Status, report.FailureOrigin, report.FailureCode)
	}
	if report.Metrics.DownloadBytes != plan.DownloadBytes || report.Metrics.DownloadEndReason != DownloadEndBudget {
		t.Fatalf("unexpected download metrics: bytes=%d reason=%s", report.Metrics.DownloadBytes, report.Metrics.DownloadEndReason)
	}
	if probeDownloads.Load() != 0 {
		t.Fatalf("expected 0 probe download hits when DownloadURL is set, got %d", probeDownloads.Load())
	}
	mu.Lock()
	defer mu.Unlock()
	if sawAuth {
		t.Fatal("ProbeToken leaked via Authorization header to external DownloadURL")
	}
	wantRanges := map[string]bool{"bytes=0-32767": true, "bytes=32768-65535": true}
	if len(gotRanges) != 2 {
		t.Fatalf("expected 2 range requests, got %v", gotRanges)
	}
	for _, r := range gotRanges {
		if !wantRanges[r] {
			t.Fatalf("unexpected Range header %q (all=%v)", r, gotRanges)
		}
		delete(wantRanges, r)
	}
}

func TestExternalDownloadBytesTemplate(t *testing.T) {
	probeSrv := httptest.NewServer(probe.Handler(probe.Options{}))
	defer probeSrv.Close()

	var sawRange bool
	dlSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Range") != "" {
			sawRange = true
		}
		n, err := strconv.Atoi(r.URL.Query().Get("bytes"))
		if err != nil || n <= 0 {
			http.Error(w, "bad bytes", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Length", strconv.Itoa(n))
		_, _ = w.Write(bytes.Repeat([]byte{0xAB}, n))
	}))
	defer dlSrv.Close()

	plan := DefaultPlan()
	plan.ProbeURL = probeSrv.URL
	plan.DownloadURL = dlSrv.URL + "/__down?bytes={bytes}"
	plan.DownloadBytes = 20000
	plan.DownloadConcurrency = 2
	plan.SampleWindow = 5 * time.Second
	plan.ProbeTimeout = 2 * time.Second
	plan.IPChecks = nil
	plan.IPProviders = nil

	report := evaluateNode(t.Context(), codec.Node{Key: "tpl-node"}, nil, plan, NewBudget(0, 2), true)
	if report.Status != Pass || report.Metrics.DownloadBytes != 20000 {
		t.Fatalf("expected pass with 20000 bytes, got status=%s bytes=%d code=%s", report.Status, report.Metrics.DownloadBytes, report.FailureCode)
	}
	if sawRange {
		t.Fatal("expected no Range header when {bytes} template is used")
	}
}

func TestExternalDownloadValidationAndAttribution(t *testing.T) {
	probeSrv := httptest.NewServer(probe.Handler(probe.Options{}))
	defer probeSrv.Close()

	cases := []struct {
		name      string
		handler   http.HandlerFunc
		wantCode  string
		wantOrig  FailureOrigin
		wantInfra bool
	}{
		{
			name: "html_hijack",
			handler: func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				_, _ = w.Write(bytes.Repeat([]byte("<html>portal</html>"), 2000))
			},
			wantCode:  "invalid_download_content",
			wantOrig:  FailureOriginUnknown,
			wantInfra: false,
		},
		{
			name: "compressed_response",
			handler: func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/octet-stream")
				w.Header().Set("Content-Encoding", "gzip")
				_, _ = w.Write(bytes.Repeat([]byte{1}, 8192))
			},
			wantCode:  "invalid_download_encoding",
			wantOrig:  FailureOriginUnknown,
			wantInfra: false,
		},
		{
			name: "rate_limited_429_is_non_infra",
			handler: func(w http.ResponseWriter, r *http.Request) {
				http.Error(w, "rate limited", http.StatusTooManyRequests)
			},
			wantCode:  "download_http_429",
			wantOrig:  FailureOriginUnknown,
			wantInfra: false,
		},
		{
			name: "forbidden_403_is_non_infra",
			handler: func(w http.ResponseWriter, r *http.Request) {
				http.Error(w, "forbidden", http.StatusForbidden)
			},
			wantCode:  "download_http_403",
			wantOrig:  FailureOriginUnknown,
			wantInfra: false,
		},
		{
			name: "missing_404_is_probe_infra",
			handler: func(w http.ResponseWriter, r *http.Request) {
				http.Error(w, "not found", http.StatusNotFound)
			},
			wantCode:  "download_http_404",
			wantOrig:  FailureOriginProbe,
			wantInfra: true,
		},
		{
			name: "range_416_is_probe_infra",
			handler: func(w http.ResponseWriter, r *http.Request) {
				http.Error(w, "range error", http.StatusRequestedRangeNotSatisfiable)
			},
			wantCode:  "download_http_416",
			wantOrig:  FailureOriginProbe,
			wantInfra: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dlSrv := httptest.NewServer(tc.handler)
			defer dlSrv.Close()

			plan := DefaultPlan()
			plan.ProbeURL = probeSrv.URL
			plan.DownloadURL = dlSrv.URL + "/file.7z"
			plan.DownloadBytes = 8192
			plan.DownloadConcurrency = 1
			plan.SampleWindow = 3 * time.Second
			plan.ProbeTimeout = 2 * time.Second
			plan.IPChecks = nil
			plan.IPProviders = nil

			report := evaluateNode(t.Context(), codec.Node{Key: tc.name}, nil, plan, NewBudget(0, 1), true)
			if report.Status != Unknown || report.FailureCode != tc.wantCode || report.FailureOrigin != tc.wantOrig || report.InfrastructureFailure != tc.wantInfra {
				t.Fatalf("got status=%s code=%s origin=%s infra=%t; want unknown/%s/%s/infra=%t",
					report.Status, report.FailureCode, report.FailureOrigin, report.InfrastructureFailure,
					tc.wantCode, tc.wantOrig, tc.wantInfra)
			}
		})
	}
}

func TestExternalDownloadRejectsHTTPSDowngradeRedirect(t *testing.T) {
	probeSrv := httptest.NewServer(probe.Handler(probe.Options{}))
	defer probeSrv.Close()

	httpTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(bytes.Repeat([]byte{0x42}, 8192))
	}))
	defer httpTarget.Close()

	httpsStart := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, httpTarget.URL+"/file.7z", http.StatusFound)
	}))
	defer httpsStart.Close()

	plan := DefaultPlan()
	plan.ProbeURL = probeSrv.URL
	plan.DownloadURL = httpsStart.URL + "/releases/file.7z"
	plan.ProbeTLSConfig = &tls.Config{InsecureSkipVerify: true}
	plan.DownloadBytes = 8192
	plan.DownloadConcurrency = 1
	plan.SampleWindow = 3 * time.Second
	plan.ProbeTimeout = 2 * time.Second
	plan.IPChecks = nil
	plan.IPProviders = nil

	report := evaluateNode(t.Context(), codec.Node{Key: "downgrade"}, nil, plan, NewBudget(0, 1), true)
	if report.Status != Unknown || report.FailureCode != "download_redirect_failed" {
		t.Fatalf("expected download_redirect_failed, got status=%s code=%s origin=%s", report.Status, report.FailureCode, report.FailureOrigin)
	}
}

func TestDownloadURLValidationAndPlanRevision(t *testing.T) {
	base := DefaultPlan()
	base.ProbeURL = "https://probe.example"
	if err := ValidatePlan(base); err != nil {
		t.Fatalf("base plan invalid: %v", err)
	}

	withDL := base
	withDL.DownloadURL = "https://github.com/org/repo/releases/download/v1/asset.7z"
	if err := ValidatePlan(withDL); err != nil {
		t.Fatalf("valid download_url rejected: %v", err)
	}
	if PlanRevision(base) == PlanRevision(withDL) {
		t.Fatal("expected PlanRevision to change when DownloadURL is configured")
	}

	// Availability and services plans must not rotate when DownloadURL changes.
	availBase, availDL := base, withDL
	availBase.Profile, availDL.Profile = ProfileAvailability, ProfileAvailability
	if PlanRevision(availBase) != PlanRevision(availDL) {
		t.Fatal("availability PlanRevision should not depend on DownloadURL")
	}
	svcBase, svcDL := base, withDL
	svcBase.Profile, svcDL.Profile = ProfileServices, ProfileServices
	if PlanRevision(svcBase) != PlanRevision(svcDL) {
		t.Fatal("services PlanRevision should not depend on DownloadURL")
	}

	// Template placeholder must validate.
	tpl := base
	tpl.DownloadURL = "https://cdn.example/__down?bytes={bytes}"
	if err := ValidatePlan(tpl); err != nil {
		t.Fatalf("template download_url rejected: %v", err)
	}

	bad := base
	bad.DownloadURL = "ftp://invalid.example/file.bin"
	if err := ValidatePlan(bad); err == nil {
		t.Fatal("expected ftp download_url to be rejected")
	}
}
