package probe

import (
	"bytes"
	"compress/zlib"
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestDownloadPayloadNonZeroAndIncompressible(t *testing.T) {
	h := Handler(Options{})
	req := httptest.NewRequest(http.MethodGet, "/api/v2/probe/download?bytes=32768", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || rec.Body.Len() != 32768 {
		t.Fatalf("status=%d len=%d", rec.Code, rec.Body.Len())
	}
	var compressed bytes.Buffer
	zw := zlib.NewWriter(&compressed)
	_, _ = zw.Write(rec.Body.Bytes())
	_ = zw.Close()
	if compressed.Len() < 32000 {
		t.Fatalf("download payload compressed too much: %d bytes", compressed.Len())
	}
}

func TestProbeStrictBearerPrefix(t *testing.T) {
	h := Handler(Options{Token: "secret"})
	for _, header := range []string{"", "secret", "bearer secret", "Basic secret", "Bearer wrong"} {
		req := httptest.NewRequest(http.MethodGet, "/api/v2/probe/health", nil)
		if header != "" {
			req.Header.Set("Authorization", header)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("header %q accepted with status %d", header, rec.Code)
		}
	}
	req := httptest.NewRequest(http.MethodGet, "/api/v2/probe/health", nil)
	req.Header.Set("Authorization", "Bearer secret")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("valid Bearer rejected: %d", rec.Code)
	}
}

func TestEmitStreamShortDurationAndJitterGuaranteesIdleAndResume(t *testing.T) {
	var frames []streamFrame
	// Default 1s FrameInterval with short 300ms duration adapts ticker automatically.
	if err := emitStream(context.Background(), 300*time.Millisecond, time.Second, func(f streamFrame) error {
		frames = append(frames, f)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	idleSeen := false
	for _, f := range frames {
		if f.Kind == "idle" {
			idleSeen = true
		}
	}
	if !idleSeen || len(frames) < 4 || frames[len(frames)-1].Kind != "done" || frames[len(frames)-2].Kind != "data" {
		t.Fatalf("expected data, idle, post-idle data, done for short duration; got %+v", frames)
	}

	frames = nil
	if err := emitStream(context.Background(), 60*time.Millisecond, 15*time.Millisecond, func(f streamFrame) error {
		frames = append(frames, f)
		if f.Kind == "idle" {
			time.Sleep(50 * time.Millisecond)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(frames) < 4 || frames[len(frames)-1].Kind != "done" || frames[len(frames)-2].Kind != "data" {
		t.Fatalf("missing post-idle data frame before done: %+v", frames)
	}
}

func TestStreamIdleBoundsCapsLongSilentGapBelowProxyTimeout(t *testing.T) {
	t0 := time.Unix(1700000000, 0)
	startShort, endShort := streamIdleBounds(t0, 600*time.Millisecond)
	if endShort.Sub(startShort) != 200*time.Millisecond || startShort.Sub(t0) != 200*time.Millisecond {
		t.Fatalf("unexpected short bounds: start=%v end=%v", startShort.Sub(t0), endShort.Sub(t0))
	}
	for _, total := range []time.Duration{90 * time.Second, 180 * time.Second} {
		idleStart, idleEnd := streamIdleBounds(t0, total)
		gap := idleEnd.Sub(idleStart)
		if gap != 25*time.Second {
			t.Fatalf("total=%s expected 25s capped idle gap, got %s", total, gap)
		}
		if idleStart.Sub(t0) < 30*time.Second || t0.Add(total).Sub(idleEnd) < 30*time.Second {
			t.Fatalf("total=%s expected active phases around idle window, got start=%s end=%s", total, idleStart.Sub(t0), idleEnd.Sub(t0))
		}
	}
}

func TestProbeDynamicPolicyFuncAndDailyLimit(t *testing.T) {
	now := time.Date(2026, 12, 2, 23, 59, 0, 0, time.UTC)
	pol := Policy{
		Token:             "tok-1",
		MaxBytesPerSecond: 10 << 20,
		DailyBytesLimit:   32768,
	}
	srv := NewServer(Options{
		PolicyFunc: func() Policy { return pol },
		Now:        func() time.Time { return now },
	})
	h := srv

	req := httptest.NewRequest(http.MethodGet, "/api/v2/probe/download?bytes=20000", nil)
	req.Header.Set("Authorization", "Bearer tok-1")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || rec.Body.Len() != 20000 {
		t.Fatalf("first download: status=%d len=%d", rec.Code, rec.Body.Len())
	}

	// Rotate token dynamically and exhaust remaining daily budget.
	pol.Token = "tok-2"
	reqOld := httptest.NewRequest(http.MethodGet, "/api/v2/probe/health", nil)
	reqOld.Header.Set("Authorization", "Bearer tok-1")
	recOld := httptest.NewRecorder()
	h.ServeHTTP(recOld, reqOld)
	if recOld.Code != http.StatusUnauthorized {
		t.Fatalf("old token should fail after rotation, got %d", recOld.Code)
	}

	req2 := httptest.NewRequest(http.MethodGet, "/api/v2/probe/download?bytes=12768", nil)
	req2.Header.Set("Authorization", "Bearer tok-2")
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusOK || rec2.Body.Len() != 12768 {
		t.Fatalf("second download: status=%d len=%d", rec2.Code, rec2.Body.Len())
	}

	// Budget exhausted: download must return 503 with Retry-After, while health stays 204.
	reqBlocked := httptest.NewRequest(http.MethodGet, "/api/v2/probe/download?bytes=1024", nil)
	reqBlocked.Header.Set("Authorization", "Bearer tok-2")
	recBlocked := httptest.NewRecorder()
	h.ServeHTTP(recBlocked, reqBlocked)
	if recBlocked.Code != http.StatusServiceUnavailable || recBlocked.Header().Get("Retry-After") != "60" {
		t.Fatalf("expected 503 Retry-After: 60 when daily limit reached, got %d retry=%q", recBlocked.Code, recBlocked.Header().Get("Retry-After"))
	}
	st := srv.Stats()
	if st.DownloadBytesTotal != 32768 || st.DownloadDailyBytes != 32768 || st.DownloadDailyLimitBytes != 32768 || st.DownloadRateLimitBPS != 10<<20 || st.RejectionsDailyLimit != 1 || st.MaxSessions != 128 || st.ActiveSessions != 0 {
		t.Fatalf("unexpected probe stats: %+v", st)
	}

	reqHealth := httptest.NewRequest(http.MethodGet, "/api/v2/probe/health", nil)
	reqHealth.Header.Set("Authorization", "Bearer tok-2")
	recHealth := httptest.NewRecorder()
	h.ServeHTTP(recHealth, reqHealth)
	if recHealth.Code != http.StatusNoContent {
		t.Fatalf("health must remain 204 when download budget is exhausted, got %d", recHealth.Code)
	}

	// Advance past UTC midnight: daily budget resets.
	now = now.Add(2 * time.Minute)
	reqNextDay := httptest.NewRequest(http.MethodGet, "/api/v2/probe/download?bytes=4096", nil)
	reqNextDay.Header.Set("Authorization", "Bearer tok-2")
	recNextDay := httptest.NewRecorder()
	h.ServeHTTP(recNextDay, reqNextDay)
	if recNextDay.Code != http.StatusOK || recNextDay.Body.Len() != 4096 {
		t.Fatalf("next UTC day download should succeed: status=%d len=%d", recNextDay.Code, recNextDay.Body.Len())
	}
}

func TestProbeDownloadRateLimitBelowChunkSize(t *testing.T) {
	// MaxBytesPerSecond smaller than 128 KiB downloadPayload must clamp chunk <= burst and succeed.
	h := Handler(Options{
		MaxBytesPerSecond: 64 << 10,
	})
	started := time.Now()
	req := httptest.NewRequest(http.MethodGet, "/api/v2/probe/download?bytes=81920", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	elapsed := time.Since(started)
	if rec.Code != http.StatusOK || rec.Body.Len() != 81920 {
		t.Fatalf("status=%d len=%d", rec.Code, rec.Body.Len())
	}
	// First burst = 64 KiB, remaining 16 KiB at 64 KiB/s takes ~250ms.
	if elapsed < 150*time.Millisecond {
		t.Fatalf("expected rate-limited download to take >=150ms, took %s", elapsed)
	}
}
