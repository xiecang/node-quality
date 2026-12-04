package nodequality

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	ipProbeUserAgent    = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
	ipMaxResponseBytes  = 32 << 10
	ipCacheLifetime     = 7 * 24 * time.Hour
	exitIPResponseLimit = 1024
)

// CheckIP executes a single IPCheck against client (or direct transport when
// check requires direct execution) and normalizes the provider response into IPResult.
func CheckIP(ctx context.Context, client *http.Client, check IPCheck, exitIP string, timeout time.Duration) IPResult {
	if check.Kind == "" {
		check.Kind = inferIPProviderKind(check.URL)
	}
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	plan := Plan{
		ProbeTimeout: timeout,
		IPChecks:     map[string]IPCheck{string(check.Kind): check},
	}
	if client == nil {
		client = http.DefaultClient
	}
	var exitFamily int
	if addr, err := netip.ParseAddr(strings.TrimSpace(exitIP)); err == nil && addr.IsGlobalUnicast() && !addr.IsPrivate() {
		exitIP = addr.String()
		exitFamily = 6
		if addr.Is4() {
			exitFamily = 4
		}
	} else {
		exitIP = ""
	}
	resolved, ok := resolveIPJob(0, string(check.Kind), check)
	if !ok {
		return IPResult{
			Provider:    string(check.Kind),
			Kind:        check.Kind,
			Status:      Unknown,
			FailureCode: IPFailureUnconfigured,
			MeasuredAt:  time.Now(),
		}
	}
	res, _ := executeIPJob(ctx, client, client, plan, resolved, exitIP, exitFamily)
	return res
}

type resolvedIPJob struct {
	index        int
	provider     string
	check        IPCheck
	spec         ipProviderSpec
	revision     string
	templateURL  string
	apiKey       string
	direct       bool
	usedTemplate bool
}

func resolveIPJob(index int, provider string, check IPCheck) (resolvedIPJob, bool) {
	kind := check.Kind
	if kind == "" {
		kind = inferIPProviderKind(check.URL)
	}
	spec, ok := lookupIPProviderSpec(kind)
	if !ok {
		return resolvedIPJob{}, false
	}
	check.Kind = kind
	apiKey := strings.TrimSpace(check.APIKey)
	if apiKey == "" && check.APIKeyEnv != "" {
		apiKey = strings.TrimSpace(os.Getenv(check.APIKeyEnv))
	}
	direct := effectiveIPCheckDirect(check, spec)
	rawURL := strings.TrimSpace(check.URL)
	if rawURL == "" {
		if direct && spec.DirectDefaultURL != "" {
			rawURL = spec.DirectDefaultURL
		} else {
			rawURL = spec.DefaultURL
		}
	}
	usedTemplate := strings.Contains(rawURL, "{ip}")
	return resolvedIPJob{
		index:        index,
		provider:     provider,
		check:        check,
		spec:         spec,
		revision:     IPCheckRevision(check),
		templateURL:  rawURL,
		apiKey:       apiKey,
		direct:       direct,
		usedTemplate: usedTemplate,
	}, true
}

func probeExitIP(ctx context.Context, client *http.Client, exitURL string, timeout time.Duration) (string, int) {
	if strings.TrimSpace(exitURL) == "" {
		return "", 0
	}
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	request, err := http.NewRequestWithContext(reqCtx, http.MethodGet, exitURL, nil)
	if err != nil {
		return "", 0
	}
	request.Header.Set("User-Agent", ipProbeUserAgent)
	response, err := client.Do(request)
	if err != nil {
		return "", 0
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return "", 0
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, exitIPResponseLimit))
	if err != nil {
		return "", 0
	}
	rawIP := ""
	var data struct {
		IP string `json:"ip"`
	}
	if json.Unmarshal(body, &data) == nil && data.IP != "" {
		rawIP = strings.TrimSpace(data.IP)
	} else {
		rawIP = strings.TrimSpace(string(body))
	}
	address, err := netip.ParseAddr(rawIP)
	if err != nil || !address.IsGlobalUnicast() || address.IsPrivate() {
		return "", 0
	}
	family := 6
	if address.Is4() {
		family = 4
	}
	return address.String(), family
}

var sharedDirectIPClients = struct {
	mu      sync.Mutex
	clients map[time.Duration]*http.Client
}{
	clients: make(map[time.Duration]*http.Client),
}

func directIPClient(plan Plan) *http.Client {
	if plan.DirectHTTPClient != nil {
		return plan.DirectHTTPClient
	}
	timeout := plan.ProbeTimeout
	sharedDirectIPClients.mu.Lock()
	defer sharedDirectIPClients.mu.Unlock()
	if client, ok := sharedDirectIPClients.clients[timeout]; ok {
		return client
	}
	if len(sharedDirectIPClients.clients) >= 8 {
		for k, c := range sharedDirectIPClients.clients {
			if tr, ok := c.Transport.(*http.Transport); ok {
				tr.CloseIdleConnections()
			}
			delete(sharedDirectIPClients.clients, k)
			break
		}
	}
	transport := &http.Transport{
		DialContext:           (&net.Dialer{Timeout: timeout, KeepAlive: 15 * time.Second}).DialContext,
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
		ForceAttemptHTTP2:     true,
		ResponseHeaderTimeout: timeout,
		TLSHandshakeTimeout:   timeout,
		IdleConnTimeout:       60 * time.Second,
		MaxIdleConnsPerHost:   4,
	}
	client := &http.Client{
		Transport:     transport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	sharedDirectIPClients.clients[timeout] = client
	return client
}

func queryIP(ctx context.Context, client *http.Client, plan Plan) []IPResult {
	checks := effectiveIPChecks(plan)
	if len(checks) == 0 {
		return []IPResult{{
			Provider:    "unconfigured",
			Status:      Unknown,
			FailureCode: IPFailureUnconfigured,
			MeasuredAt:  time.Now(),
		}}
	}

	exit, exitFamily := probeExitIP(ctx, client, plan.ExitIPURL, plan.ProbeTimeout)

	providers := make([]string, 0, len(checks))
	for provider := range checks {
		providers = append(providers, provider)
	}
	sort.Strings(providers)

	results := make([]IPResult, len(providers))
	fresh := make([]bool, len(providers))

	var wave1, wave2 []resolvedIPJob
	needDirect := false
	for i, provider := range providers {
		job, ok := resolveIPJob(i, provider, checks[provider])
		if !ok {
			results[i] = IPResult{
				Provider:    provider,
				Kind:        checks[provider].Kind,
				Status:      Unknown,
				FailureCode: IPFailureUnconfigured,
				MeasuredAt:  time.Now(),
			}
			continue
		}
		if cached, hit := lookupCachedIP(ctx, plan, exit, exitFamily, job); hit {
			results[i] = cached
			continue
		}
		if job.direct {
			needDirect = true
		}
		if job.usedTemplate || job.direct {
			wave2 = append(wave2, job)
		} else {
			wave1 = append(wave1, job)
		}
	}

	var directClient *http.Client
	if needDirect {
		directClient = directIPClient(plan)
	}

	runWave := func(jobs []resolvedIPJob) {
		if len(jobs) == 0 {
			return
		}
		runOne := func(job resolvedIPJob) {
			if cached, hit := lookupCachedIP(ctx, plan, exit, exitFamily, job); hit {
				results[job.index] = cached
				return
			}
			res, isFreshPass := executeIPJob(ctx, client, directClient, plan, job, exit, exitFamily)
			results[job.index] = res
			fresh[job.index] = isFreshPass
		}
		if len(jobs) == 1 {
			runOne(jobs[0])
			return
		}
		var wg sync.WaitGroup
		for _, job := range jobs {
			wg.Go(func() {
				runOne(job)
			})
		}
		wg.Wait()
	}

	runWave(wave1)

	// If ExitIPURL failed or was unset, adopt the first verified self-IP exit for Wave 2 templates & cache lookups.
	if exit == "" {
		for _, job := range wave1 {
			r := results[job.index]
			if r.Status == Pass && r.IP != "" {
				exit, exitFamily = r.IP, r.Family
				break
			}
		}
	}

	runWave(wave2)

	observedByFamily := make(map[int]string, 2)
	conflict := false
	for _, result := range results {
		if result.Status == Pass {
			if prev, ok := observedByFamily[result.Family]; !ok {
				observedByFamily[result.Family] = result.IP
			} else if result.IP != prev {
				conflict = true
				break
			}
		}
	}
	if conflict {
		for i := range results {
			results[i].Status = Unknown
			results[i].Conflict = true
			results[i].FailureCode = IPFailureConflict
			results[i].Confidence = 0
			results[i].Reputation = nil
			results[i].RiskScore = nil
		}
		return results
	}
	if plan.SaveIP != nil {
		for i := range results {
			if fresh[i] && results[i].Status == Pass {
				if err := plan.SaveIP(ctx, results[i]); err != nil {
					results[i].Status = Unknown
					results[i].FailureCode = IPFailureCacheSave
				}
			}
		}
	}
	return results
}

func lookupCachedIP(ctx context.Context, plan Plan, exit string, exitFamily int, job resolvedIPJob) (IPResult, bool) {
	if exit == "" || plan.LookupIP == nil {
		return IPResult{}, false
	}
	cached, ok, err := plan.LookupIP(ctx, IPCacheKey{
		IP:            exit,
		Family:        exitFamily,
		Provider:      job.provider,
		CheckRevision: job.revision,
	})
	if err != nil || !ok {
		return IPResult{}, false
	}
	if cached.CheckRevision != job.revision || cached.Provider != job.provider || cached.IP != exit || cached.Family != exitFamily || cached.Status != Pass || !cached.ExpiresAt.After(time.Now()) {
		return IPResult{}, false
	}
	if cached.Kind == "" {
		cached.Kind = job.check.Kind
	}
	return cached, true
}

func executeIPJob(ctx context.Context, proxyClient, directClient *http.Client, plan Plan, job resolvedIPJob, exit string, exitFamily int) (IPResult, bool) {
	now := time.Now()
	result := IPResult{
		CheckRevision: job.revision,
		Provider:      job.provider,
		Kind:          job.check.Kind,
		Status:        Unknown,
		MeasuredAt:    now,
		ExpiresAt:     now.Add(ipCacheLifetime),
	}
	if (job.usedTemplate || job.direct) && exit == "" {
		result.FailureCode = IPFailureMissingExitIP
		return result, false
	}
	targetURL := job.templateURL
	if job.usedTemplate {
		targetURL = strings.ReplaceAll(targetURL, "{ip}", url.QueryEscape(exit))
	}
	if job.check.APIKeyEnv != "" && job.apiKey == "" {
		result.FailureCode = IPFailureMissingAPIKey
		return result, false
	}
	if job.spec.RequireAPIKey && job.apiKey == "" {
		if parsed, err := url.Parse(targetURL); err != nil || parsed.Query().Get("key") == "" {
			result.FailureCode = IPFailureMissingAPIKey
			return result, false
		}
	}
	activeClient := proxyClient
	if job.direct {
		activeClient = directClient
	}
	if activeClient == nil {
		result.FailureCode = IPFailureNetwork
		return result, false
	}

	reqCtx, cancel := context.WithTimeout(ctx, plan.ProbeTimeout)
	defer cancel()
	request, err := job.spec.BuildRequest(reqCtx, targetURL, ipRequestContext{
		ExitIP: exit,
		APIKey: job.apiKey,
	})
	if err != nil {
		result.FailureCode = IPFailureInvalidResponse
		return result, false
	}
	request.Header.Set("User-Agent", ipProbeUserAgent)
	request.Header.Set("Accept", "application/json, text/plain;q=0.5")

	response, err := activeClient.Do(request)
	if err != nil {
		result.FailureCode = classifyIPRequestError(err)
		return result, false
	}
	defer response.Body.Close()

	body, err := io.ReadAll(io.LimitReader(response.Body, ipMaxResponseBytes))
	if err != nil {
		result.FailureCode = classifyIPRequestError(err)
		return result, false
	}
	if failCode := classifyIPHTTPFailure(response.StatusCode, body); failCode != IPFailureNone {
		result.FailureCode = failCode
		return result, false
	}

	sig, failCode := job.spec.Parse(body, ipRequestContext{
		ExitIP: exit,
		APIKey: job.apiKey,
	})
	if failCode != IPFailureNone {
		result.FailureCode = failCode
		return result, false
	}

	ipText := strings.TrimSpace(sig.IP)
	if ipText == "" {
		ipText = exit
	}
	ipAddr, err := netip.ParseAddr(ipText)
	if err != nil || !ipAddr.IsGlobalUnicast() || ipAddr.IsPrivate() {
		result.FailureCode = IPFailureInvalidResponse
		return result, false
	}
	result.IP = ipAddr.String()
	result.Family = 6
	if ipAddr.Is4() {
		result.Family = 4
	}
	if exit != "" && (job.usedTemplate || job.direct || result.Family == exitFamily) && result.IP != exit {
		result.FailureCode = IPFailureExitIPMismatch
		return result, false
	}

	country := strings.ToUpper(strings.TrimSpace(sig.Country))
	if len(country) == 2 && country[0] >= 'A' && country[0] <= 'Z' && country[1] >= 'A' && country[1] <= 'Z' {
		result.Country = country
	}
	asn := strings.TrimSpace(sig.ASN)
	if len(asn) > 128 {
		asn = asn[:128]
	}
	result.ASN = asn
	if sig.NetworkType.Valid() {
		result.NetworkType = sig.NetworkType
	}
	result.Native = sig.Native
	if sig.RiskScore != nil && *sig.RiskScore >= 0 && *sig.RiskScore <= 100 {
		result.RiskScore = new(clampScore(*sig.RiskScore))
	}
	if sig.Reputation != nil && *sig.Reputation >= 0 && *sig.Reputation <= 100 && sig.Confidence >= 0 && sig.Confidence <= 1 {
		result.Reputation = new(clampScore(*sig.Reputation))
		result.Confidence = sig.Confidence
	}
	result.Status = Pass
	result.FailureCode = IPFailureNone
	return result, true
}

func classifyIPRequestError(err error) IPFailureCode {
	if errors.Is(err, context.DeadlineExceeded) {
		return IPFailureTimeout
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return IPFailureTimeout
	}
	return IPFailureNetwork
}

func classifyIPHTTPFailure(statusCode int, body []byte) IPFailureCode {
	if statusCode == http.StatusTooManyRequests {
		return IPFailureRateLimited
	}
	if looksLikeChallengeBody(body) {
		return IPFailureChallenge
	}
	if statusCode != http.StatusOK {
		return IPFailureHTTPError
	}
	return IPFailureNone
}

func looksLikeChallengeBody(body []byte) bool {
	if len(body) == 0 {
		return false
	}
	trimmed := strings.TrimSpace(string(body))
	if strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") {
		return false
	}
	lower := strings.ToLower(trimmed)
	for _, marker := range []string{
		"cf-chl-",
		"just a moment...",
		"verify you are human",
		"attention required! | cloudflare",
		"cf-turnstile",
		"captcha",
	} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

func reusableIPResults(reused []IPResult, plan Plan, now time.Time) bool {
	checks := effectiveIPChecks(plan)
	if len(checks) == 0 {
		return len(reused) > 0
	}
	byProvider := make(map[string]IPResult, len(reused))
	for _, r := range reused {
		byProvider[r.Provider] = r
	}
	for name, check := range checks {
		r, ok := byProvider[name]
		if !ok || r.Status != Pass || r.CheckRevision != IPCheckRevision(check) || !r.ExpiresAt.After(now) {
			return false
		}
	}
	return true
}
