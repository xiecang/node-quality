package nodequality

import (
	"context"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"
)

const (
	defaultUnlockUserAgent = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.5 Safari/605.1.15"
	maxServiceConcurrency  = 4
	defaultMaxBodyBytes    = 64 << 10
	htmlMaxBodyBytes       = 1 << 20
)

type serviceRunner func(ctx context.Context, client *http.Client, check ServiceCheck, defaultURL string, result *ServiceResult)

type serviceSpec struct {
	kind       ServiceKind
	version    string
	defaultURL string
	requireURL bool
	run        serviceRunner
}

var serviceRegistry = map[ServiceKind]serviceSpec{
	ServiceHTTP: {
		kind:       ServiceHTTP,
		version:    "v1",
		requireURL: true,
		run:        runHTTPServiceCheck,
	},
	ServiceImgur: {
		kind:       ServiceImgur,
		version:    "v1",
		defaultURL: "https://i.imgur.com/hI88z6W.jpeg",
		run:        runImgurServiceCheck,
	},
	ServiceOpenAIMobile: {
		kind:       ServiceOpenAIMobile,
		version:    "v1",
		requireURL: true,
		run:        runOpenAIMobileServiceCheck,
	},
	ServiceAnthropic: {
		kind:       ServiceAnthropic,
		version:    "v1",
		defaultURL: "https://api.anthropic.com/v1/models",
		run:        runAnthropicServiceCheck,
	},
	ServiceOpenAIWeb: {
		kind:       ServiceOpenAIWeb,
		version:    "v1",
		defaultURL: "https://api.openai.com/compliance/cookie_requirements",
		run:        runOpenAIWebCheck,
	},
	ServiceClaude: {
		kind:       ServiceClaude,
		version:    "v1",
		defaultURL: "https://claude.ai/cdn-cgi/trace",
		run:        runClaudeCheck,
	},
	ServiceGemini: {
		kind:       ServiceGemini,
		version:    "v1",
		defaultURL: "https://gemini.google.com/",
		run:        runGeminiCheck,
	},
	ServiceMuseAI: {
		kind:       ServiceMuseAI,
		version:    "v1",
		defaultURL: "https://muse.ai",
		run:        runMuseAICheck,
	},
	ServiceYouTubePremium: {
		kind:       ServiceYouTubePremium,
		version:    "v1",
		defaultURL: "https://www.youtube.com/premium?hl=en",
		run:        runYouTubePremiumCheck,
	},
	ServiceNetflix: {
		kind:       ServiceNetflix,
		version:    "v1",
		defaultURL: "https://www.netflix.com",
		run:        runNetflixCheck,
	},
	ServiceDisneyPlus: {
		kind:       ServiceDisneyPlus,
		version:    "v1",
		defaultURL: "https://disney.api.edge.bamgrid.com",
		run:        runDisneyPlusCheck,
	},
	ServicePrimeVideo: {
		kind:       ServicePrimeVideo,
		version:    "v1",
		defaultURL: "https://www.primevideo.com",
		run:        runPrimeVideoCheck,
	},
	ServiceSpotify: {
		kind:       ServiceSpotify,
		version:    "v1",
		defaultURL: "https://www.spotify.com/api/content/v1/country-selector?platform=web&format=json",
		run:        runSpotifyCheck,
	},
	ServiceTikTok: {
		kind:       ServiceTikTok,
		version:    "v1",
		defaultURL: "https://www.tiktok.com",
		run:        runTikTokCheck,
	},
	ServiceBahamut: {
		kind:       ServiceBahamut,
		version:    "v1",
		defaultURL: "https://ani.gamer.com.tw",
		run:        runBahamutCheck,
	},
	ServiceBilibiliCN: {
		kind:       ServiceBilibiliCN,
		version:    "v1",
		defaultURL: "https://api.bilibili.com/pgc/player/web/playurl?avid=82846771&qn=0&type=&otype=json&ep_id=307247&fourk=1&fnver=0&fnval=16&module=bangumi",
		run:        runBilibiliCNCheck,
	},
	ServiceBilibiliHKTW: {
		kind:       ServiceBilibiliHKTW,
		version:    "v1",
		defaultURL: "https://api.bilibili.com/pgc/player/web/playurl?avid=18281381&cid=29892777&qn=0&type=&otype=json&ep_id=183799&fourk=1&fnver=0&fnval=16&module=bangumi",
		run:        runBilibiliHKTWCheck,
	},
}

func lookupServiceSpec(kind ServiceKind) (serviceSpec, bool) {
	spec, ok := serviceRegistry[kind]
	return spec, ok
}

// ServiceCheckKinds returns the sorted list of all supported ServiceCheck.Kind identifiers.
func ServiceCheckKinds() []ServiceKind {
	kinds := make([]ServiceKind, 0, len(serviceRegistry))
	for kind := range serviceRegistry {
		kinds = append(kinds, kind)
	}
	sort.Slice(kinds, func(i, j int) bool { return kinds[i] < kinds[j] })
	return kinds
}

// BuiltinUnlockChecks returns the full built-in media and AI unlock check preset map.
func BuiltinUnlockChecks() map[string]ServiceCheck {
	return map[string]ServiceCheck{
		"OpenAI":         {Kind: ServiceOpenAIWeb},
		"OpenAI-Android": {Kind: ServiceOpenAIMobile, URL: "https://android.chat.openai.com"},
		"OpenAI-iOS":     {Kind: ServiceOpenAIMobile, URL: "https://ios.chat.openai.com/"},
		"Anthropic":      {Kind: ServiceAnthropic},
		"Claude":         {Kind: ServiceClaude},
		"Gemini":         {Kind: ServiceGemini},
		"MuseAI":         {Kind: ServiceMuseAI},
		"YouTube":        {Kind: ServiceYouTubePremium},
		"Netflix":        {Kind: ServiceNetflix},
		"Disney+":        {Kind: ServiceDisneyPlus},
		"PrimeVideo":     {Kind: ServicePrimeVideo},
		"Spotify":        {Kind: ServiceSpotify},
		"TikTok":         {Kind: ServiceTikTok},
		"Bahamut":        {Kind: ServiceBahamut},
		"Bilibili-CN":    {Kind: ServiceBilibiliCN},
		"Bilibili-HKTW":  {Kind: ServiceBilibiliHKTW},
		"Imgur":          {Kind: ServiceImgur},
	}
}

// CheckService executes a single ServiceCheck via client and records measurement evidence
// (including MeasuredAt, Status, Region, and Detail). Expiry policy is left to the caller.
func CheckService(ctx context.Context, client *http.Client, check ServiceCheck, timeout time.Duration) ServiceResult {
	return checkOptionalService(ctx, client, check, timeout)
}

func serviceBodyStatus(body []byte) (Status, string) {
	text := strings.ToLower(string(body))
	for _, marker := range []string{
		"you may be connected to a disallowed isp",
		"sorry, you have been blocked",
		"unsupported_country",
		"not available in your country",
		"not supported in your country",
		"country is not supported",
	} {
		if strings.Contains(text, marker) {
			return Fail, "service_region_blocked"
		}
	}
	for _, marker := range []string{"cf-chl-", "verify you are human", "just a moment...", "captcha"} {
		if strings.Contains(text, marker) {
			return Unknown, "service_challenge"
		}
	}
	return Pass, ""
}

func checkOptionalService(ctx context.Context, client *http.Client, check ServiceCheck, timeout time.Duration) ServiceResult {
	result := ServiceResult{
		Status:        Unknown,
		MeasuredAt:    time.Now(),
		CheckRevision: ServiceCheckRevision(check),
	}
	spec, ok := lookupServiceSpec(check.Kind)
	if !ok {
		result.FailureCode = "unsupported_service"
		return result
	}
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if client == nil {
		client = http.DefaultClient
	}
	spec.run(ctx, client, check, spec.defaultURL, &result)
	return result
}

func effectiveTargetURL(check ServiceCheck, fallback string) string {
	if check.URL != "" {
		return check.URL
	}
	return fallback
}

func followRedirectsClient(base *http.Client, maxRedirects int) *http.Client {
	cloned := *base
	cloned.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) >= maxRedirects {
			return http.ErrUseLastResponse
		}
		return nil
	}
	return &cloned
}

func noRedirectClient(base *http.Client) *http.Client {
	cloned := *base
	cloned.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		return http.ErrUseLastResponse
	}
	return &cloned
}

func doServiceRequest(ctx context.Context, client *http.Client, method, rawURL string, body io.Reader, headers map[string]string, maxBytes int64, failOnTruncate bool) (resp *http.Response, payload []byte, failureCode string) {
	req, err := http.NewRequestWithContext(ctx, method, rawURL, body)
	if err != nil {
		return nil, nil, "invalid_url"
	}
	req.Header.Set("User-Agent", defaultUnlockUserAgent)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err = client.Do(req)
	if err != nil {
		return nil, nil, "network"
	}
	defer resp.Body.Close()
	if maxBytes <= 0 {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))
		return resp, nil, ""
	}
	limit := maxBytes
	if failOnTruncate {
		limit = maxBytes + 1
	}
	payload, err = io.ReadAll(io.LimitReader(resp.Body, limit))
	if err != nil {
		return resp, payload, "body_incomplete"
	}
	if failOnTruncate && int64(len(payload)) > maxBytes {
		return resp, nil, "body_incomplete"
	}
	if !failOnTruncate {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))
	}
	return resp, payload, ""
}

func runHTTPServiceCheck(ctx context.Context, client *http.Client, check ServiceCheck, _ string, result *ServiceResult) {
	resp, body, failCode := doServiceRequest(ctx, client, http.MethodGet, check.URL, nil, map[string]string{"User-Agent": "Mozilla/5.0"}, defaultMaxBodyBytes, true)
	if resp != nil {
		result.HTTPStatus = resp.StatusCode
	}
	if failCode != "" {
		result.FailureCode = failCode
		return
	}
	status, code := serviceBodyStatus(body)
	if status != Pass {
		result.Status = status
		result.FailureCode = code
		return
	}
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		result.Status = Pass
	} else {
		result.FailureCode = "service_http_error"
	}
}

func runImgurServiceCheck(ctx context.Context, client *http.Client, check ServiceCheck, defaultURL string, result *ServiceResult) {
	target := effectiveTargetURL(check, defaultURL)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		result.FailureCode = "invalid_url"
		return
	}
	req.Header.Set("User-Agent", "Mozilla/5.0")
	resp, err := client.Do(req)
	if err != nil {
		result.FailureCode = "network"
		return
	}
	defer resp.Body.Close()
	result.HTTPStatus = resp.StatusCode
	if resp.StatusCode == http.StatusOK && strings.HasPrefix(strings.ToLower(resp.Header.Get("Content-Type")), "image/") {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))
		result.Status = Pass
		return
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, defaultMaxBodyBytes+1))
	if err != nil || len(body) > defaultMaxBodyBytes {
		result.FailureCode = "body_incomplete"
		return
	}
	status, code := serviceBodyStatus(body)
	if status != Pass {
		result.Status = status
		result.FailureCode = code
		return
	}
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		result.Status = Pass
	} else {
		result.FailureCode = "service_http_error"
	}
}

func runOpenAIMobileServiceCheck(ctx context.Context, client *http.Client, check ServiceCheck, _ string, result *ServiceResult) {
	resp, body, failCode := doServiceRequest(ctx, client, http.MethodGet, check.URL, nil, map[string]string{"User-Agent": "Mozilla/5.0"}, defaultMaxBodyBytes, true)
	if resp != nil {
		result.HTTPStatus = resp.StatusCode
	}
	if failCode != "" {
		result.FailureCode = failCode
		return
	}
	status, code := serviceBodyStatus(body)
	if status != Pass {
		result.Status = status
		result.FailureCode = code
		return
	}
	text := strings.ToLower(string(body))
	switch {
	case strings.Contains(text, "disallowed isp"), strings.Contains(text, "sorry, you have been blocked"):
		result.Status = Fail
		result.FailureCode = "service_blocked"
	case (resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusForbidden) && strings.Contains(text, "request is not allowed. please try again later."):
		result.Status = Pass
	default:
		result.FailureCode = "unexpected_service_response"
	}
}

func runAnthropicServiceCheck(ctx context.Context, client *http.Client, check ServiceCheck, defaultURL string, result *ServiceResult) {
	target := effectiveTargetURL(check, defaultURL)
	resp, body, failCode := doServiceRequest(ctx, client, http.MethodGet, target, nil, map[string]string{"User-Agent": "Mozilla/5.0"}, defaultMaxBodyBytes, true)
	if resp != nil {
		result.HTTPStatus = resp.StatusCode
	}
	if failCode != "" {
		result.FailureCode = failCode
		return
	}
	status, code := serviceBodyStatus(body)
	if status != Pass {
		result.Status = status
		result.FailureCode = code
		return
	}
	text := strings.ToLower(string(body))
	switch {
	case resp.StatusCode == http.StatusUnauthorized && strings.Contains(text, "authentication_error"):
		result.Status = Pass
	case resp.StatusCode == http.StatusForbidden && strings.Contains(text, "forbidden"):
		result.Status = Fail
		result.FailureCode = "service_region_blocked"
	default:
		result.FailureCode = "unexpected_service_response"
	}
}
