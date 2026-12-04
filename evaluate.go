package nodequality

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptrace"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/xiecang/node-quality/v2/codec"
	"github.com/xiecang/node-quality/v2/engine"
	"github.com/xiecang/node-quality/v2/filter"
)

func probeEndpoint(base, path string) string {
	return strings.TrimRight(base, "/") + "/api/v2/probe/" + path
}

func setProbeHeaders(request *http.Request, plan Plan) {
	request.Header.Set("Accept-Encoding", "identity")
	if plan.ProbeToken != "" {
		request.Header.Set("Authorization", "Bearer "+plan.ProbeToken)
	}
}

func probeClient(dial engine.DialContext, plan Plan, h2 bool) (*http.Client, *http.Transport) {
	if dial == nil {
		dial = (&net.Dialer{KeepAlive: 15 * time.Second}).DialContext
	}
	connect := func(ctx context.Context, network, address string) (net.Conn, error) {
		ctx, cancel := context.WithTimeout(ctx, plan.ProbeTimeout)
		defer cancel()
		return dial(ctx, network, address)
	}
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12}
	if plan.ProbeTLSConfig != nil {
		tlsConfig = plan.ProbeTLSConfig.Clone()
	}
	if !h2 {
		tlsConfig.NextProtos = []string{"http/1.1"}
	}
	transport := &http.Transport{
		DialContext:           connect,
		TLSClientConfig:       tlsConfig,
		ForceAttemptHTTP2:     h2,
		DisableCompression:    true,
		ResponseHeaderTimeout: plan.ProbeTimeout,
		TLSHandshakeTimeout:   plan.ProbeTimeout,
		IdleConnTimeout:       30 * time.Second,
		MaxIdleConnsPerHost:   5,
	}
	if !h2 {
		transport.TLSNextProto = make(map[string]func(string, *tls.Conn) http.RoundTripper)
	}
	return &http.Client{
		Transport:     transport,
		CheckRedirect: func(r *http.Request, via []*http.Request) error { return http.ErrUseLastResponse },
	}, transport
}

const maxExternalDownloadRedirects = 5

func downloadClient(dial engine.DialContext, plan Plan) (*http.Client, *http.Transport) {
	client, transport := probeClient(dial, plan, false)
	if plan.DownloadConcurrency > transport.MaxIdleConnsPerHost {
		transport.MaxIdleConnsPerHost = plan.DownloadConcurrency
	}
	if strings.TrimSpace(plan.DownloadURL) == "" {
		return client, transport
	}
	client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) >= maxExternalDownloadRedirects {
			return fmt.Errorf("%w: exceeded %d hops", errDownloadRedirect, maxExternalDownloadRedirects)
		}
		if len(via) > 0 {
			initial := via[0]
			if strings.EqualFold(initial.URL.Scheme, "https") && !strings.EqualFold(req.URL.Scheme, "https") {
				return fmt.Errorf("%w: downgraded from HTTPS", errDownloadRedirect)
			}
			req.Header.Del("Authorization")
			req.Header.Del("Cookie")
			if ae := initial.Header.Get("Accept-Encoding"); ae != "" {
				req.Header.Set("Accept-Encoding", ae)
			}
			if rng := initial.Header.Get("Range"); rng != "" {
				req.Header.Set("Range", rng)
			}
		}
		return nil
	}
	return client, transport
}

const (
	controlProbeHealthyTTL   = 3 * time.Second
	controlProbeUnhealthyTTL = time.Second
	controlProbeRecheckTTL   = time.Second
	maxControlClients        = 16
	maxControlCacheEntries   = 64
)

type controlClientKey struct {
	tlsConfig *tls.Config
	timeout   time.Duration
}

type controlCacheKey struct {
	probeURL  string
	tokenHash [sha256.Size]byte
	tlsConfig *tls.Config
}

type controlCacheEntry struct {
	checkedAt time.Time
	healthy   bool
	inflight  chan struct{}
}

var sharedControlProber = struct {
	clientMu sync.Mutex
	clients  map[controlClientKey]*http.Client

	cacheMu sync.Mutex
	entries map[controlCacheKey]*controlCacheEntry
}{
	clients: make(map[controlClientKey]*http.Client),
	entries: make(map[controlCacheKey]*controlCacheEntry),
}

func sharedControlClient(plan Plan) *http.Client {
	key := controlClientKey{tlsConfig: plan.ProbeTLSConfig, timeout: plan.ProbeTimeout}
	sharedControlProber.clientMu.Lock()
	defer sharedControlProber.clientMu.Unlock()
	if client, ok := sharedControlProber.clients[key]; ok {
		return client
	}
	if len(sharedControlProber.clients) >= maxControlClients {
		for k, c := range sharedControlProber.clients {
			if tr, ok := c.Transport.(*http.Transport); ok {
				tr.CloseIdleConnections()
			}
			delete(sharedControlProber.clients, k)
			break
		}
	}
	client, tr := probeClient(nil, plan, false)
	tr.IdleConnTimeout = 60 * time.Second
	tr.MaxIdleConnsPerHost = 4
	sharedControlProber.clients[key] = client
	return client
}

func controlCacheKeyFor(plan Plan) controlCacheKey {
	return controlCacheKey{
		probeURL:  strings.TrimRight(plan.ProbeURL, "/"),
		tokenHash: sha256.Sum256([]byte(plan.ProbeToken)),
		tlsConfig: plan.ProbeTLSConfig,
	}
}

func probeControlCached(ctx context.Context, plan Plan, maxHealthyAge time.Duration) bool {
	key := controlCacheKeyFor(plan)
	for {
		sharedControlProber.cacheMu.Lock()
		entry := sharedControlProber.entries[key]
		if entry != nil && !entry.checkedAt.IsZero() {
			ttl := controlProbeUnhealthyTTL
			if entry.healthy {
				ttl = maxHealthyAge
			}
			if time.Since(entry.checkedAt) < ttl {
				ok := entry.healthy
				sharedControlProber.cacheMu.Unlock()
				return ok
			}
		}
		if entry != nil && entry.inflight != nil {
			wait := entry.inflight
			sharedControlProber.cacheMu.Unlock()
			select {
			case <-wait:
				continue
			case <-ctx.Done():
				return false
			}
		}
		if entry == nil {
			if len(sharedControlProber.entries) >= maxControlCacheEntries {
				var oldestKey controlCacheKey
				var oldestAt time.Time
				for k, e := range sharedControlProber.entries {
					if e.inflight != nil {
						continue
					}
					if oldestAt.IsZero() || e.checkedAt.Before(oldestAt) {
						oldestKey, oldestAt = k, e.checkedAt
					}
				}
				if !oldestAt.IsZero() {
					delete(sharedControlProber.entries, oldestKey)
				}
			}
			entry = &controlCacheEntry{}
			sharedControlProber.entries[key] = entry
		}
		ch := make(chan struct{})
		entry.inflight = ch
		sharedControlProber.cacheMu.Unlock()

		// Decouple the singleflight probe from any single caller's cancellation (it remains
		// bounded by plan.ProbeTimeout inside probeControl) so a canceled lease never poisons
		// the process-wide control cache for concurrent waiters, while this caller still honors ctx.
		probeCtx := context.WithoutCancel(ctx)
		resultCh := make(chan bool, 1)
		go func() {
			ok := false
			defer func() {
				sharedControlProber.cacheMu.Lock()
				entry.healthy = ok
				entry.checkedAt = time.Now()
				entry.inflight = nil
				close(ch)
				sharedControlProber.cacheMu.Unlock()
				resultCh <- ok
			}()
			ok = probeControl(probeCtx, plan)
		}()
		select {
		case ok := <-resultCh:
			return ok
		case <-ctx.Done():
			return false
		}
	}
}

// Evaluate executes bounded native-core measurements on up to 200 nodes per batch.
func Evaluate(ctx context.Context, nodes []codec.Node, plan Plan, budget *Budget) ([]Report, error) {
	if err := ValidatePlan(plan); err != nil {
		return nil, err
	}
	if len(nodes) > 200 {
		return nil, errors.New("evaluation batch exceeds 200 nodes")
	}
	if budget == nil {
		return nil, errors.New("shared bandwidth budget required")
	}
	targets := nodes
	if len(plan.TargetKeys) > 0 {
		targets = nil
		wanted := make(map[string]bool, len(plan.TargetKeys))
		for _, key := range plan.TargetKeys {
			wanted[key] = true
		}
		for _, node := range nodes {
			if wanted[node.Key] {
				targets = append(targets, node)
				delete(wanted, node.Key)
			}
		}
		if len(wanted) > 0 {
			return nil, errors.New("target is absent from dependency graph")
		}
	}
	selector := plan.TargetSelector
	if selector == nil || !plan.hasPreparedFilter || plan.preparedFilter != plan.Filter {
		var err error
		selector, err = filter.Compile(filter.Options{
			Filter: plan.Filter,
		})
		if err != nil {
			return nil, err
		}
	}
	mask, err := selector.Match(targets)
	if err != nil {
		return nil, err
	}
	selectedTargets := make([]codec.Node, 0, len(targets))
	for i, node := range targets {
		if mask[i] {
			selectedTargets = append(selectedTargets, node)
		}
	}
	targets = selectedTargets
	if len(targets) == 0 {
		return []Report{}, nil
	}
	if plan.Profile == ProfileAI && len(targets) > plan.AI.CandidateLimit {
		return nil, errors.New("AI candidate limit exceeded")
	}
	closure, err := codec.DependencyClosure(targets, nodes)
	if err != nil {
		return nil, err
	}
	batch, err := engine.OpenBatch(ctx, closure, plan.Core)
	if err != nil {
		return nil, err
	}
	defer batch.Close()

	control := true
	if plan.Profile != ProfileServices {
		control = probeControlCached(ctx, plan, controlProbeHealthyTTL)
	}
	recheckControl := func(c context.Context) bool {
		return probeControlCached(c, plan, controlProbeRecheckTTL)
	}

	concurrency := plan.LivenessConcurrency
	if plan.Profile == ProfileAI {
		concurrency = plan.AI.Concurrency
	}
	concurrency = min(concurrency, len(targets))
	jobs := make(chan int)
	reports := make([]Report, len(targets))
	var wg sync.WaitGroup
	for range concurrency {
		wg.Go(func() {
			for index := range jobs {
				node := targets[index]
				dial, e := batch.Dialer(node.Key)
				if e != nil {
					r := newReport(node, plan)
					r.GeneralStatus = Unknown
					r.FailureCode = capabilityFailureCode(e)
					r.CompletedAt = time.Now()
					reports[index] = r
					continue
				}
				reports[index] = evaluateNodeWithControl(ctx, node, dial, plan, budget, control, recheckControl)
			}
		})
	}
	for i := range targets {
		select {
		case jobs <- i:
		case <-ctx.Done():
			close(jobs)
			wg.Wait()
			return nil, ctx.Err()
		}
	}
	close(jobs)
	wg.Wait()
	return reports, nil
}

func newReport(node codec.Node, plan Plan) Report {
	version := engine.MihomoVersion
	if plan.Core == engine.SingBox {
		version = engine.SingBoxVersion
	}
	return Report{
		SchemaVersion:      codec.SchemaVersion,
		MetricVersion:      MetricVersion,
		NodeKey:            node.Key,
		EvaluationRevision: PlanRevision(plan),
		WorkerID:           plan.WorkerID,
		Environment:        plan.Environment,
		Core:               plan.Core,
		CoreVersion:        version,
		Profile:            plan.Profile,
		Status:             Unknown,
		GeneralStatus:      Unknown,
		MeasuredAt:         time.Now(),
		Services:           make(map[string]ServiceResult),
	}
}

func probeControl(ctx context.Context, plan Plan) bool {
	client := sharedControlClient(plan)
	ctx, cancel := context.WithTimeout(ctx, plan.ProbeTimeout)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, probeEndpoint(plan.ProbeURL, "health"), nil)
	if err != nil {
		return false
	}
	setProbeHeaders(request, plan)
	response, err := client.Do(request)
	if err != nil {
		return false
	}
	response.Body.Close()
	return response.StatusCode == http.StatusNoContent && response.Header.Get("X-Node-Quality-Probe") == "2"
}

func evaluateNode(ctx context.Context, node codec.Node, dial engine.DialContext, plan Plan, budget *Budget, control bool) Report {
	return evaluateNodeWithControl(ctx, node, dial, plan, budget, control, func(c context.Context) bool {
		return probeControl(c, plan)
	})
}

func evaluateNodeWithControl(ctx context.Context, node codec.Node, dial engine.DialContext, plan Plan, budget *Budget, control bool, recheckControl func(context.Context) bool) (report Report) {
	report = newReport(node, plan)
	defer func() {
		report.CompletedAt = time.Now()
		if plan.Profile == ProfileAvailability || plan.Profile == ProfileServices {
			report.GeneralStatus = Unknown
			return
		}
		if report.GeneralMeasuredAt.IsZero() {
			report.GeneralMeasuredAt = report.CompletedAt
		}
		if report.GeneralStatus != Pass {
			report.GeneralStatus = report.Status
			report.GeneralFailureCode = report.FailureCode
			report.GeneralFailureOrigin = report.FailureOrigin
		}
	}()
	client, transport := probeClient(dial, plan, false)
	defer transport.CloseIdleConnections()

	if plan.Profile == ProfileServices {
		report.Status = Pass
		now := time.Now()
		serviceEvidence := plan.ServiceEvidence[node.Key]
		names := make([]string, 0, len(plan.ServiceChecks))
		for name := range plan.ServiceChecks {
			names = append(names, name)
		}
		slices.Sort(names)
		type serviceJob struct {
			name  string
			check ServiceCheck
		}
		var pending []serviceJob
		for _, name := range names {
			check := plan.ServiceChecks[name]
			previous := serviceEvidence[name]
			if isReusableServiceResult(previous, check, now, plan.ServiceCacheTTL) {
				report.Services[name] = previous
			} else {
				pending = append(pending, serviceJob{name: name, check: check})
			}
		}
		if len(pending) > 0 {
			workers := min(maxServiceConcurrency, len(pending))
			jobs := make(chan serviceJob, len(pending))
			for _, job := range pending {
				jobs <- job
			}
			close(jobs)
			var mu sync.Mutex
			var wg sync.WaitGroup
			for range workers {
				wg.Go(func() {
					for job := range jobs {
						res := checkOptionalService(ctx, client, job.check, plan.ProbeTimeout)
						mu.Lock()
						report.Services[job.name] = res
						mu.Unlock()
					}
				})
			}
			wg.Wait()
		}
		if len(effectiveIPChecks(plan)) > 0 {
			report.IP = queryIP(ctx, client, plan)
		}
		if plan.ServiceCacheTTL > 0 {
			report.FreshUntil = now.Add(plan.ServiceCacheTTL)
			for _, name := range names {
				if !report.Services[name].MeasuredAt.IsZero() {
					report.FreshUntil = minTimeEvidence(report.FreshUntil, report.Services[name].MeasuredAt.Add(plan.ServiceCacheTTL))
				}
			}
		}
		return
	}

	var cold, reused []time.Duration
	failed := 0
	var healthError error
	healthHTTPStatus := 0
	attempts := 5
	if plan.Profile == ProfileAvailability {
		attempts = 1
	}
	for i := 0; i < attempts; i++ {
		report.Metrics.HealthAttempts++
		probeCtx, cancel := context.WithTimeout(ctx, plan.ProbeTimeout)
		request, err := http.NewRequestWithContext(probeCtx, http.MethodGet, probeEndpoint(plan.ProbeURL, "health"), nil)
		if err == nil {
			setProbeHeaders(request, plan)
			wasReused := false
			request = request.WithContext(httptrace.WithClientTrace(request.Context(), &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) { wasReused = info.Reused }}))
			started := time.Now()
			response, e := client.Do(request)
			err = e
			if e == nil {
				response.Body.Close()
				probeSig := response.Header.Get("X-Node-Quality-Probe") == "2"
				if response.StatusCode == http.StatusProxyAuthRequired && !probeSig {
					err = errNodeAuthRequired
				} else if response.StatusCode != http.StatusNoContent {
					err = &probeHTTPError{status: response.StatusCode}
					healthHTTPStatus = response.StatusCode
				} else if !probeSig {
					err = errInvalidProbeSignature
				} else {
					if wasReused {
						reused = append(reused, time.Since(started))
					} else {
						cold = append(cold, time.Since(started))
					}
				}
			}
		}
		cancel()
		if err != nil {
			healthError = err
			failed++
			origin, _ := failureOrigin(err, ctx)
			transient := attempts > 1 && origin == FailureOriginUnknown && healthHTTPStatus == 0 && !errors.Is(err, errInvalidProbeSignature)
			if !transient || failed > 1 {
				break
			}
		}
	}
	report.Metrics.HealthFailures = failed
	report.Metrics.ColdHealthSamples = len(cold)
	report.Metrics.ReusedHealthSamples = len(reused)
	report.Metrics.ColdHealthMedian = median(cold)
	report.Metrics.ReusedHealthMedian = median(reused)
	if len(cold)+len(reused) == 0 {
		report.FailureOrigin, report.FailureCode = failureOrigin(healthError, ctx)
		if report.FailureOrigin != FailureOriginNode && ctx.Err() == nil && (healthHTTPStatus != 0 || !control || !recheckControl(ctx)) {
			report.FailureOrigin = FailureOriginProbe
			report.FailureCode = "probe_unavailable"
			if healthHTTPStatus != 0 {
				report.FailureCode = fmt.Sprintf("probe_http_%d", healthHTTPStatus)
			}
		} else if report.FailureOrigin != FailureOriginNode && report.FailureCode == "" {
			if errors.Is(healthError, errInvalidProbeSignature) {
				report.FailureCode = "invalid_probe_signature"
			} else {
				report.FailureCode = networkFailureCode(healthError, "unreachable")
			}
		}
		report.Status = Unknown
		if report.FailureOrigin == FailureOriginNode {
			report.Status = Fail
		} else if report.FailureOrigin == FailureOriginEnvironment || report.FailureOrigin == FailureOriginProbe {
			report.InfrastructureFailure = true
		}
		return
	}
	if plan.Profile == ProfileAvailability {
		report.Status = Pass
		report.FreshUntil = time.Now().Add(24 * time.Hour)
		return
	}
	maxHealthFailures := 0
	if attempts > 1 && healthHTTPStatus == 0 && !errors.Is(healthError, errInvalidProbeSignature) {
		if origin, _ := failureOrigin(healthError, ctx); origin == FailureOriginUnknown {
			maxHealthFailures = 1
		}
	}
	if failed > maxHealthFailures {
		report.FailureOrigin, report.FailureCode = failureOrigin(healthError, ctx)
		if report.FailureOrigin != FailureOriginNode && ctx.Err() == nil && (healthHTTPStatus != 0 || !control || !recheckControl(ctx)) {
			report.FailureOrigin = FailureOriginProbe
			report.FailureCode = "probe_unavailable"
			if healthHTTPStatus != 0 {
				report.FailureCode = fmt.Sprintf("probe_http_%d", healthHTTPStatus)
			}
		} else if report.FailureOrigin != FailureOriginNode && report.FailureCode == "" {
			if errors.Is(healthError, errInvalidProbeSignature) {
				report.FailureCode = "invalid_probe_signature"
			} else {
				report.FailureCode = "request_failures"
			}
		}
		report.Status = Unknown
		if report.FailureOrigin == FailureOriginNode {
			report.Status = Fail
		} else if report.FailureOrigin == FailureOriginEnvironment || report.FailureOrigin == FailureOriginProbe {
			report.InfrastructureFailure = true
		}
		return
	}

	reusedReport, downloadReused := reusableGeneral(node, plan)
	var download Metrics
	var measured time.Time
	var err error
	if downloadReused {
		download = reusedReport.Metrics
		measured = reusedReport.GeneralMeasuredAt
	} else {
		dlClient := client
		if strings.TrimSpace(plan.DownloadURL) != "" {
			var dlTransport *http.Transport
			dlClient, dlTransport = downloadClient(dial, plan)
			defer dlTransport.CloseIdleConnections()
		}
		download, err = measureDownload(ctx, dlClient, plan, budget)
		measured = time.Now()
	}
	report.GeneralReused = downloadReused
	report.Metrics.DownloadHeadersMedian = download.DownloadHeadersMedian
	report.Metrics.DownloadHeaderSamples = download.DownloadHeaderSamples
	report.Metrics.DownloadReusedHeaderSamples = download.DownloadReusedHeaderSamples
	report.Metrics.RateLimitBytesPerSecond = download.RateLimitBytesPerSecond
	report.Metrics.BandwidthQueueWait = download.BandwidthQueueWait
	report.Metrics.DownloadEndReason = download.DownloadEndReason
	report.Metrics.DownloadNodeConcurrency = download.DownloadNodeConcurrency
	report.Metrics.DownloadBytes = download.DownloadBytes
	report.Metrics.DownloadDuration = download.DownloadDuration
	report.Metrics.GoodputBytesPerSecond = download.GoodputBytesPerSecond
	report.Metrics.AggregateLimiterWait = download.AggregateLimiterWait
	report.Metrics.RateLimited = download.RateLimited
	report.GeneralMeasuredAt = measured
	if err != nil {
		report.FailureOrigin, report.FailureCode = failureOrigin(err, ctx)
		if report.FailureCode == "" {
			switch {
			case errors.Is(err, errInvalidProbeSignature):
				report.FailureCode = "invalid_probe_signature"
			case errors.Is(err, errInvalidDownloadEncoding):
				report.FailureCode = "invalid_download_encoding"
			case errors.Is(err, errInvalidDownloadContent):
				report.FailureCode = "invalid_download_content"
			case errors.Is(err, errDownloadRedirect):
				report.FailureCode = "download_redirect_failed"
			default:
				report.FailureCode = "download_incomplete"
			}
		}
		if probeErr, ok := errors.AsType[*probeHTTPError](err); ok {
			report.FailureOrigin = FailureOriginProbe
			report.FailureCode = fmt.Sprintf("probe_http_%d", probeErr.status)
		} else if extErr, ok := errors.AsType[*externalDownloadHTTPError](err); ok {
			report.FailureCode = fmt.Sprintf("download_http_%d", extErr.status)
			if extErr.isProbeOrigin() {
				report.FailureOrigin = FailureOriginProbe
			}
		}
		if report.FailureOrigin != FailureOriginNode && ctx.Err() == nil && (!control || !recheckControl(ctx)) {
			report.FailureOrigin = FailureOriginProbe
		}
		report.Status = Unknown
		if report.FailureOrigin == FailureOriginNode {
			report.Status = Fail
		} else if report.FailureOrigin == FailureOriginEnvironment || report.FailureOrigin == FailureOriginProbe {
			report.InfrastructureFailure = true
		}
		return
	}

	report.Status = Pass
	report.GeneralStatus = Pass
	report.FreshUntil = report.GeneralMeasuredAt.Add(24 * time.Hour)
	if downloadReused && reusableIPResults(reusedReport.IP, plan, time.Now()) {
		report.IP = append([]IPResult(nil), reusedReport.IP...)
	} else {
		report.IP = queryIP(ctx, client, plan)
	}
	if plan.Profile == ProfileAI {
		transport.CloseIdleConnections()
		report.Streams = measureStreams(ctx, dial, plan)
		report.FreshUntil = time.Now().Add(plan.AI.Validity)
		streamRank := func(s StreamResult) int {
			if s.Status == Fail {
				return 4
			}
			if s.Status == Unknown {
				if s.FailureOrigin == FailureOriginEnvironment || s.FailureOrigin == FailureOriginProbe {
					return 3
				}
				return 2
			}
			return 1
		}
		bestRank := 1
		for _, stream := range report.Streams {
			if rank := streamRank(stream); rank > bestRank {
				bestRank = rank
				report.Status = stream.Status
				report.FailureCode = stream.FailureCode
				report.FailureOrigin = stream.FailureOrigin
			}
		}
		if report.Status != Pass && report.FailureOrigin != FailureOriginNode && ctx.Err() == nil && (!control || !recheckControl(ctx)) {
			report.Status = Unknown
			report.FailureOrigin = FailureOriginProbe
			report.InfrastructureFailure = true
		}
		if report.Status == Unknown && (report.FailureOrigin == FailureOriginEnvironment || report.FailureOrigin == FailureOriginProbe) {
			report.InfrastructureFailure = true
		}
	}
	return
}

func isReusableServiceResult(previous ServiceResult, check ServiceCheck, now time.Time, cacheTTL time.Duration) bool {
	if previous.CheckRevision != ServiceCheckRevision(check) || previous.MeasuredAt.IsZero() {
		return false
	}
	if cacheTTL > 0 && !now.Before(previous.MeasuredAt.Add(cacheTTL)) {
		return false
	}
	return true
}

func minTimeEvidence(a, b time.Time) time.Time {
	if b.Before(a) {
		return b
	}
	return a
}

func reusableGeneral(node codec.Node, plan Plan) (Report, bool) {
	r, ok := plan.GeneralEvidence[node.Key]
	if !ok {
		return Report{}, false
	}
	remaining := plan.AI.Duration + 20*time.Second + time.Duration(len(effectiveIPChecks(plan))+1)*plan.ProbeTimeout
	if plan.Profile != ProfileAI || r.Profile != ProfileGeneral || r.NodeKey != node.Key || r.Core != plan.Core || r.WorkerID != plan.WorkerID || r.Environment != plan.Environment || r.Status != Pass || r.InfrastructureFailure || r.GeneralMeasuredAt.IsZero() || !time.Now().Add(remaining).Before(r.FreshUntil) || !time.Now().Before(r.GeneralMeasuredAt.Add(24*time.Hour)) {
		return Report{}, false
	}
	version := engine.MihomoVersion
	if plan.Core == engine.SingBox {
		version = engine.SingBoxVersion
	}
	if r.CoreVersion != version {
		return Report{}, false
	}
	general := plan
	general.Profile = ProfileGeneral
	if r.EvaluationRevision != PlanRevision(general) || r.Metrics.DownloadBytes <= 0 || r.Metrics.DownloadDuration <= 0 {
		return Report{}, false
	}
	return r, true
}

func median(values []time.Duration) time.Duration {
	if len(values) == 0 {
		return 0
	}
	slices.Sort(values)
	middle := len(values) / 2
	if len(values)%2 == 1 {
		return values[middle]
	}
	return values[middle-1] + (values[middle]-values[middle-1])/2
}
