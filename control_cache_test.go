package nodequality

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xiecang/node-quality/v2/engine"
)

func TestProbeControlSharedCacheAndKeepAlive(t *testing.T) {
	var hits atomic.Int64
	var remoteAddrs sync.Map
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		remoteAddrs.Store(r.RemoteAddr, true)
		time.Sleep(25 * time.Millisecond)
		w.Header().Set("X-Node-Quality-Probe", "2")
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	plan := DefaultPlan()
	plan.ProbeURL = srv.URL
	plan.ProbeTimeout = 2 * time.Second

	// 12 concurrent callers should coalesce via singleflight into 1 HTTP request.
	var wg sync.WaitGroup
	results := make([]bool, 12)
	for i := range results {
		wg.Go(func() {
			results[i] = probeControlCached(t.Context(), plan, controlProbeHealthyTTL)
		})
	}
	wg.Wait()
	for i, ok := range results {
		if !ok {
			t.Fatalf("caller %d got unhealthy control probe", i)
		}
	}
	if got := hits.Load(); got != 1 {
		t.Fatalf("expected singleflight to coalesce 12 concurrent calls into 1 HTTP request, got %d", got)
	}

	// Uncached probeControl should reuse the Keep-Alive TCP connection (same RemoteAddr).
	if !probeControl(context.Background(), plan) {
		t.Fatal("second keep-alive probeControl failed")
	}
	addrCount := 0
	remoteAddrs.Range(func(_, _ any) bool {
		addrCount++
		return true
	})
	if addrCount != 1 {
		t.Fatalf("expected Keep-Alive reuse (1 remote addr), saw %d distinct TCP connections", addrCount)
	}
}

func TestProbeControlCachedDoesNotPoisonCacheOnCanceledLeader(t *testing.T) {
	started := make(chan struct{}, 1)
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case started <- struct{}{}:
		default:
		}
		<-release
		w.Header().Set("X-Node-Quality-Probe", "2")
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	plan := DefaultPlan()
	plan.ProbeURL = srv.URL
	plan.ProbeTimeout = 2 * time.Second

	leaderCtx, cancelLeader := context.WithCancel(t.Context())
	leaderRes := make(chan bool, 1)
	go func() {
		leaderRes <- probeControlCached(leaderCtx, plan, controlProbeHealthyTTL)
	}()
	<-started
	waiterRes := make(chan bool, 1)
	go func() {
		waiterRes <- probeControlCached(t.Context(), plan, controlProbeHealthyTTL)
	}()
	// Cancel leader before the probe responds; waiter and subsequent callers must still observe healthy=true.
	cancelLeader()
	if ok := <-leaderRes; ok {
		t.Fatal("expected canceled leader to return false")
	}
	close(release)
	if ok := <-waiterRes; !ok {
		t.Fatal("expected concurrent waiter to observe healthy=true despite leader cancellation")
	}
	if ok := probeControlCached(t.Context(), plan, controlProbeHealthyTTL); !ok {
		t.Fatal("expected cached entry to remain healthy=true")
	}
}

func TestCompactReportJSONRoundTrip(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Millisecond)
	r := Report{
		SchemaVersion:      2,
		MetricVersion:      MetricVersion,
		NodeKey:            strings.Repeat("a", 64),
		EvaluationRevision: strings.Repeat("b", 64),
		WorkerID:           "ali",
		Environment:        "home",
		Core:               engine.SingBox,
		CoreVersion:        engine.SingBoxVersion,
		Profile:            ProfileAvailability,
		Status:             Unknown,
		GeneralStatus:      Unknown,
		MeasuredAt:         now,
		CompletedAt:        now,
		FailureCode:        "dial_timeout",
		FailureOrigin:      FailureOriginUnknown,
		Metrics: Metrics{
			HealthAttempts: 1,
			HealthFailures: 1,
		},
	}
	raw, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	for _, omitted := range []string{"goodput_bytes_per_second", "download_bytes", "download_end_reason", "general_measured_at", "fresh_until"} {
		if strings.Contains(text, omitted) {
			t.Fatalf("expected zero field %q to be omitted from compact JSON: %s", omitted, text)
		}
	}
	if len(raw) > 700 {
		t.Fatalf("expected compact availability failure JSON <= 700 bytes, got %d: %s", len(raw), text)
	}
	var decoded Report
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.Metrics.HealthAttempts != 1 || decoded.Metrics.HealthFailures != 1 || decoded.Metrics.GoodputBytesPerSecond != 0 || !decoded.FreshUntil.IsZero() {
		t.Fatalf("unexpected round-trip decode: %+v", decoded)
	}
}
