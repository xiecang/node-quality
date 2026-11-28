package nodequality

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"sync"
)

const (
	disneyAuthHeader     = "Bearer ZGlzbmV5JmJyb3dzZXImMS4wLjA.Cu56AgSfBTDag5NiRA81oLHkDZfu5L3CKadnefEAY84"
	disneyDevicePayload  = `{"deviceFamily":"browser","applicationRuntime":"chrome","deviceProfile":"windows","attributes":{}}`
	bahamutChromeUA      = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36"
	geminiRegionMarker   = `,2,1,200,"`
	netflixFastAPIPath   = "/netflix/speedtest/v2?https=true&token=YXNkZmFzZGxmbnNkYWZoYXNkZmhrYWxm&urlCount=5"
	netflixFastAPIDefURL = "https://api.fast.com" + netflixFastAPIPath
)

var claudeBlockedRegions = map[string]struct{}{
	"AF": {}, "BY": {}, "CN": {}, "CU": {}, "HK": {},
	"IR": {}, "KP": {}, "MO": {}, "RU": {}, "SY": {},
}

var geminiBlockedAlpha3 = map[string]struct{}{
	"CHN": {}, "RUS": {}, "BLR": {}, "CUB": {}, "IRN": {},
	"PRK": {}, "SYR": {}, "HKG": {}, "MAC": {},
}

// isoAlpha3ToAlpha2 maps common ISO 3166-1 alpha-3 country codes (used by Gemini) to alpha-2.
var isoAlpha3ToAlpha2 = map[string]string{
	"AFG": "AF", "ALB": "AL", "DZA": "DZ", "AND": "AD", "AGO": "AO", "ARG": "AR", "ARM": "AM", "AUS": "AU",
	"AUT": "AT", "AZE": "AZ", "BHS": "BS", "BHR": "BH", "BGD": "BD", "BLR": "BY", "BEL": "BE", "BLZ": "BZ",
	"BOL": "BO", "BIH": "BA", "BRA": "BR", "BRN": "BN", "BGR": "BG", "KHM": "KH", "CMR": "CM", "CAN": "CA",
	"CHL": "CL", "CHN": "CN", "COL": "CO", "CRI": "CR", "HRV": "HR", "CUB": "CU", "CYP": "CY", "CZE": "CZ",
	"DNK": "DK", "DOM": "DO", "ECU": "EC", "EGY": "EG", "SLV": "SV", "EST": "EE", "ETH": "ET", "FIN": "FI",
	"FRA": "FR", "GEO": "GE", "DEU": "DE", "GHA": "GH", "GRC": "GR", "GTM": "GT", "HKG": "HK", "HUN": "HU",
	"ISL": "IS", "IND": "IN", "IDN": "ID", "IRN": "IR", "IRQ": "IQ", "IRL": "IE", "ISR": "IL", "ITA": "IT",
	"JAM": "JM", "JPN": "JP", "JOR": "JO", "KAZ": "KZ", "KEN": "KE", "KOR": "KR", "PRK": "KP", "KWT": "KW",
	"KGZ": "KG", "LAO": "LA", "LVA": "LV", "LBN": "LB", "LBY": "LY", "LIE": "LI", "LTU": "LT", "LUX": "LU",
	"MAC": "MO", "MYS": "MY", "MDV": "MV", "MLT": "MT", "MEX": "MX", "MDA": "MD", "MCO": "MC", "MNG": "MN",
	"MNE": "ME", "MAR": "MA", "MMR": "MM", "NPL": "NP", "NLD": "NL", "NZL": "NZ", "NIC": "NI", "NGA": "NG",
	"MKD": "MK", "NOR": "NO", "OMN": "OM", "PAK": "PK", "PAN": "PA", "PRY": "PY", "PER": "PE", "PHL": "PH",
	"POL": "PL", "PRT": "PT", "PRI": "PR", "QAT": "QA", "ROU": "RO", "RUS": "RU", "SAU": "SA", "SRB": "RS",
	"SGP": "SG", "SVK": "SK", "SVN": "SI", "ZAF": "ZA", "ESP": "ES", "LKA": "LK", "SWE": "SE", "CHE": "CH",
	"SYR": "SY", "TWN": "TW", "TJK": "TJ", "THA": "TH", "TUN": "TN", "TUR": "TR", "TKM": "TM", "UKR": "UA",
	"ARE": "AE", "GBR": "GB", "USA": "US", "URY": "UY", "UZB": "UZ", "VEN": "VE", "VNM": "VN", "YEM": "YE",
}

func normalizeRegionCode(code string) string {
	code = strings.ToUpper(strings.TrimSpace(code))
	if idx := strings.IndexByte(code, '-'); idx > 0 {
		code = code[:idx]
	}
	if len(code) == 3 {
		if alpha2, ok := isoAlpha3ToAlpha2[code]; ok {
			return alpha2
		}
	}
	if len(code) == 2 && code[0] >= 'A' && code[0] <= 'Z' && code[1] >= 'A' && code[1] <= 'Z' {
		return code
	}
	return ""
}

func parseCloudflareTraceLoc(body []byte) string {
	for _, line := range strings.Split(string(body), "\n") {
		if loc, ok := strings.CutPrefix(strings.TrimSpace(line), "loc="); ok {
			return normalizeRegionCode(loc)
		}
	}
	return ""
}

func extractQuotedField(body, key string) string {
	needle := `"` + key + `"`
	rest := body
	for {
		idx := strings.Index(rest, needle)
		if idx < 0 {
			return ""
		}
		rest = rest[idx+len(needle):]
		colon := strings.IndexByte(rest, ':')
		if colon < 0 {
			return ""
		}
		// Ensure only whitespace separates key and ':'.
		if strings.TrimSpace(rest[:colon]) != "" {
			continue
		}
		val := strings.TrimLeft(rest[colon+1:], " \t\r\n")
		if !strings.HasPrefix(val, `"`) {
			continue
		}
		val = val[1:]
		end := strings.IndexByte(val, '"')
		if end < 0 {
			return ""
		}
		return val[:end]
	}
}

func resolveServiceEndpoint(baseOverride, defaultURL, relativePath string) string {
	if baseOverride == "" {
		return defaultURL
	}
	return strings.TrimRight(baseOverride, "/") + relativePath
}

func classifyRestrictedHTTPStatus(status int) (Status, string, bool) {
	if status == http.StatusForbidden || status == http.StatusUnavailableForLegalReasons {
		return Fail, "service_region_blocked", true
	}
	if status < 200 || status >= 300 {
		return Unknown, "service_http_error", true
	}
	return Pass, "", false
}

// 1. OpenAI / ChatGPT Web
func runOpenAIWebCheck(ctx context.Context, client *http.Client, check ServiceCheck, defaultURL string, result *ServiceResult) {
	traceURL := resolveServiceEndpoint(check.URL, "https://chat.openai.com/cdn-cgi/trace", "/cdn-cgi/trace")
	complianceURL := resolveServiceEndpoint(check.URL, defaultURL, "/compliance/cookie_requirements")

	var traceRegion string
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		if _, body, failCode := doServiceRequest(ctx, client, http.MethodGet, traceURL, nil, nil, defaultMaxBodyBytes, false); failCode == "" {
			traceRegion = parseCloudflareTraceLoc(body)
		}
	}()

	resp, body, failCode := doServiceRequest(ctx, client, http.MethodGet, complianceURL, nil, nil, defaultMaxBodyBytes, false)
	wg.Wait()
	result.Region = traceRegion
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
	if st, fc, restricted := classifyRestrictedHTTPStatus(resp.StatusCode); restricted {
		result.Status = st
		result.FailureCode = fc
		return
	}
	result.Status = Pass
}

// 2. Claude Web (Cloudflare trace region allowlist)
func runClaudeCheck(ctx context.Context, client *http.Client, check ServiceCheck, defaultURL string, result *ServiceResult) {
	target := effectiveTargetURL(check, defaultURL)
	resp, body, failCode := doServiceRequest(ctx, client, http.MethodGet, target, nil, nil, defaultMaxBodyBytes, false)
	if resp != nil {
		result.HTTPStatus = resp.StatusCode
	}
	if failCode != "" {
		result.FailureCode = failCode
		return
	}
	loc := parseCloudflareTraceLoc(body)
	if loc == "" {
		if status, code := serviceBodyStatus(body); status != Pass {
			result.Status = status
			result.FailureCode = code
			return
		}
		result.FailureCode = "unexpected_service_response"
		return
	}
	result.Region = loc
	if _, blocked := claudeBlockedRegions[loc]; blocked {
		result.Status = Fail
		result.FailureCode = "service_region_blocked"
		return
	}
	result.Status = Pass
}

// 3. Google Gemini
func runGeminiCheck(ctx context.Context, client *http.Client, check ServiceCheck, defaultURL string, result *ServiceResult) {
	target := effectiveTargetURL(check, defaultURL)
	c := followRedirectsClient(client, 5)
	resp, body, failCode := doServiceRequest(ctx, c, http.MethodGet, target, nil, nil, htmlMaxBodyBytes, false)
	if resp != nil {
		result.HTTPStatus = resp.StatusCode
	}
	if failCode != "" {
		result.FailureCode = failCode
		return
	}
	text := string(body)
	if idx := strings.Index(text, geminiRegionMarker); idx >= 0 {
		start := idx + len(geminiRegionMarker)
		if len(text) >= start+3 {
			code := text[start : start+3]
			if code[0] >= 'A' && code[0] <= 'Z' && code[1] >= 'A' && code[1] <= 'Z' && code[2] >= 'A' && code[2] <= 'Z' {
				if region := normalizeRegionCode(code); region != "" {
					result.Region = region
				} else {
					result.Region = code
				}
				if _, blocked := geminiBlockedAlpha3[code]; blocked {
					result.Status = Fail
					result.FailureCode = "service_region_blocked"
					return
				}
				result.Status = Pass
				return
			}
		}
	}
	if status, code := serviceBodyStatus(body); status != Pass {
		result.Status = status
		result.FailureCode = code
		return
	}
	result.FailureCode = "unexpected_service_response"
}

// 4. Muse AI
func runMuseAICheck(ctx context.Context, client *http.Client, check ServiceCheck, defaultURL string, result *ServiceResult) {
	target := effectiveTargetURL(check, defaultURL)
	c := followRedirectsClient(client, 5)
	resp, body, failCode := doServiceRequest(ctx, c, http.MethodGet, target, nil, nil, 256<<10, false)
	if resp != nil {
		result.HTTPStatus = resp.StatusCode
	}
	if failCode != "" {
		result.FailureCode = failCode
		return
	}
	text := string(body)
	landedOnAYMH := resp.Request != nil && resp.Request.URL != nil && strings.EqualFold(resp.Request.URL.Hostname(), "auth.muse.ai")
	behindAntiBot := landedOnAYMH || strings.Contains(text, "Sorry, something went wrong") || strings.Contains(text, "static.facebook.com/images/logos")
	if behindAntiBot {
		result.Status = Unknown
		result.FailureCode = "service_challenge"
		result.Detail = "risky"
		return
	}
	if st, fc, restricted := classifyRestrictedHTTPStatus(resp.StatusCode); restricted {
		result.Status = st
		result.FailureCode = fc
		return
	}
	result.Status = Pass
}

// 5. YouTube Premium
func runYouTubePremiumCheck(ctx context.Context, client *http.Client, check ServiceCheck, defaultURL string, result *ServiceResult) {
	target := effectiveTargetURL(check, defaultURL)
	c := followRedirectsClient(client, 5)
	resp, body, failCode := doServiceRequest(ctx, c, http.MethodGet, target, nil, nil, htmlMaxBodyBytes, false)
	if resp != nil {
		result.HTTPStatus = resp.StatusCode
	}
	if failCode != "" {
		result.FailureCode = failCode
		return
	}
	text := string(body)
	result.Region = extractYouTubeRegion(text)
	lower := strings.ToLower(text)
	for _, blocked := range []string{
		"youtube premium is not available in your country",
		"premium is not available in your country",
		"premium is not available in your region",
	} {
		if strings.Contains(lower, blocked) {
			result.Status = Fail
			result.FailureCode = "service_region_blocked"
			return
		}
	}
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		for _, okMarker := range []string{"youtube premium", "ad-free", `"browseid":"spunlimited"`} {
			if strings.Contains(lower, okMarker) {
				result.Status = Pass
				return
			}
		}
	}
	if status, code := serviceBodyStatus(body); status != Pass {
		result.Status = status
		result.FailureCode = code
		return
	}
	result.FailureCode = "unexpected_service_response"
}

func extractYouTubeRegion(body string) string {
	for _, key := range []string{"GL", "countryCode", "country_code"} {
		if v := normalizeRegionCode(extractQuotedField(body, key)); v != "" {
			return v
		}
	}
	if _, rest, ok := strings.Cut(body, `id="country-code"`); ok {
		if _, afterGT, ok := strings.Cut(rest, ">"); ok {
			if code, _, ok := strings.Cut(afterGT, "<"); ok {
				return normalizeRegionCode(code)
			}
		}
	}
	return ""
}

// 6. Netflix
func runNetflixCheck(ctx context.Context, client *http.Client, check ServiceCheck, _ string, result *ServiceResult) {
	fastURL := resolveServiceEndpoint(check.URL, netflixFastAPIDefURL, netflixFastAPIPath)
	title1URL := resolveServiceEndpoint(check.URL, "https://www.netflix.com/title/81280792", "/title/81280792")
	title2URL := resolveServiceEndpoint(check.URL, "https://www.netflix.com/title/70143836", "/title/70143836")
	regionURL := resolveServiceEndpoint(check.URL, "https://www.netflix.com/title/80018499", "/title/80018499")

	// Step 1: fast.com CDN API
	if resp, body, failCode := doServiceRequest(ctx, followRedirectsClient(client, 3), http.MethodGet, fastURL, nil, nil, defaultMaxBodyBytes, false); failCode == "" && resp != nil {
		result.HTTPStatus = resp.StatusCode
		if resp.StatusCode == http.StatusForbidden {
			result.Status = Fail
			result.FailureCode = "service_region_blocked"
			return
		}
		if resp.StatusCode == http.StatusOK {
			var fastData struct {
				Targets []struct {
					Location struct {
						Country string `json:"country"`
					} `json:"location"`
				} `json:"targets"`
			}
			if json.Unmarshal(body, &fastData) == nil && len(fastData.Targets) > 0 {
				if country := normalizeRegionCode(fastData.Targets[0].Location.Country); country != "" {
					result.Status = Pass
					result.Region = country
					result.Detail = "full"
					return
				}
			}
		}
	}

	// Step 2: Concurrent licensed title probes (matches clash-verge-rev).
	noRedir := noRedirectClient(client)
	var status1, status2 int
	var fail1, fail2 string
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		resp, _, fc := doServiceRequest(ctx, noRedir, http.MethodGet, title1URL, nil, nil, 0, false)
		fail1 = fc
		if resp != nil {
			status1 = resp.StatusCode
		}
	}()
	go func() {
		defer wg.Done()
		resp, _, fc := doServiceRequest(ctx, noRedir, http.MethodGet, title2URL, nil, nil, 0, false)
		fail2 = fc
		if resp != nil {
			status2 = resp.StatusCode
		}
	}()
	wg.Wait()

	if fail1 != "" || fail2 != "" {
		if fail1 != "" {
			result.FailureCode = fail1
		} else {
			result.FailureCode = fail2
		}
		return
	}
	result.HTTPStatus = status1
	if status1 == http.StatusNotFound && status2 == http.StatusNotFound {
		result.Status = Pass
		result.Detail = "originals_only"
		return
	}
	if status1 == http.StatusForbidden || status2 == http.StatusForbidden {
		result.Status = Fail
		result.FailureCode = "service_region_blocked"
		return
	}
	if status1 == http.StatusOK || status1 == http.StatusMovedPermanently || status2 == http.StatusOK || status2 == http.StatusMovedPermanently {
		result.Status = Pass
		result.Detail = "full"
		if resp, _, fc := doServiceRequest(ctx, noRedir, http.MethodGet, regionURL, nil, nil, 0, false); fc == "" && resp != nil {
			if loc := resp.Header.Get("Location"); loc != "" {
				parts := strings.Split(loc, "/")
				if len(parts) > 3 {
					if r := normalizeRegionCode(parts[3]); r != "" {
						result.Region = r
					}
				}
			}
			if result.Region == "" {
				result.Region = "US"
			}
		}
		return
	}
	result.FailureCode = "unexpected_service_response"
}

// 7. Disney+
func runDisneyPlusCheck(ctx context.Context, client *http.Client, check ServiceCheck, _ string, result *ServiceResult) {
	devicesURL := resolveServiceEndpoint(check.URL, "https://disney.api.edge.bamgrid.com/devices", "/devices")
	tokenURL := resolveServiceEndpoint(check.URL, "https://disney.api.edge.bamgrid.com/token", "/token")
	graphqlURL := resolveServiceEndpoint(check.URL, "https://disney.api.edge.bamgrid.com/graph/v1/device/graphql", "/graph/v1/device/graphql")
	previewURL := resolveServiceEndpoint(check.URL, "https://disneyplus.com", "/availability")
	homeURL := resolveServiceEndpoint(check.URL, "https://www.disneyplus.com/", "/home")

	// Step 1: Device assertion
	resp, body, failCode := doServiceRequest(ctx, client, http.MethodPost, devicesURL, strings.NewReader(disneyDevicePayload), map[string]string{
		"Authorization": disneyAuthHeader,
		"Content-Type":  "application/json",
	}, defaultMaxBodyBytes, false)
	if resp != nil {
		result.HTTPStatus = resp.StatusCode
	}
	if failCode != "" {
		result.FailureCode = failCode
		return
	}
	if resp.StatusCode == http.StatusForbidden {
		result.Status = Fail
		result.FailureCode = "service_region_blocked"
		return
	}
	var devResp struct {
		Assertion string `json:"assertion"`
	}
	if json.Unmarshal(body, &devResp) != nil || devResp.Assertion == "" {
		result.FailureCode = "unexpected_service_response"
		return
	}

	// Step 2: Token exchange
	form := url.Values{
		"grant_type":         {"urn:ietf:params:oauth:grant-type:token-exchange"},
		"latitude":           {"0"},
		"longitude":          {"0"},
		"platform":           {"browser"},
		"subject_token":      {devResp.Assertion},
		"subject_token_type": {"urn:bamtech:params:oauth:token-type:device"},
	}.Encode()
	resp, body, failCode = doServiceRequest(ctx, client, http.MethodPost, tokenURL, strings.NewReader(form), map[string]string{
		"Authorization": disneyAuthHeader,
		"Content-Type":  "application/x-www-form-urlencoded",
	}, defaultMaxBodyBytes, false)
	if resp != nil {
		result.HTTPStatus = resp.StatusCode
	}
	if failCode != "" {
		result.FailureCode = failCode
		return
	}
	lowerToken := strings.ToLower(string(body))
	if resp.StatusCode == http.StatusForbidden || strings.Contains(lowerToken, "forbidden-location") || strings.Contains(lowerToken, "403 error") {
		result.Status = Fail
		result.FailureCode = "service_region_blocked"
		return
	}
	var tokenResp struct {
		RefreshToken string `json:"refresh_token"`
	}
	if json.Unmarshal(body, &tokenResp) != nil || tokenResp.RefreshToken == "" {
		tokenResp.RefreshToken = extractQuotedField(string(body), "refresh_token")
	}
	if tokenResp.RefreshToken == "" {
		result.FailureCode = "unexpected_service_response"
		return
	}

	// Step 3: Concurrently check preview redirect and GraphQL refreshToken.
	redirClient := followRedirectsClient(client, 5)
	var unavailable bool
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		pResp, _, fc := doServiceRequest(ctx, redirClient, http.MethodGet, previewURL, nil, nil, 0, false)
		if fc != "" || pResp == nil || pResp.Request == nil || pResp.Request.URL == nil {
			unavailable = true
			return
		}
		finalURL := strings.ToLower(pResp.Request.URL.String())
		unavailable = strings.Contains(finalURL, "preview") || strings.Contains(finalURL, "unavailable")
	}()

	gqlReqBody, _ := json.Marshal(map[string]any{
		"query": "mutation refreshToken($input: RefreshTokenInput!) { refreshToken(refreshToken: $input) { activeSession { sessionId } } }",
		"variables": map[string]any{
			"input": map[string]any{"refreshToken": tokenResp.RefreshToken},
		},
	})
	resp, body, failCode = doServiceRequest(ctx, client, http.MethodPost, graphqlURL, bytes.NewReader(gqlReqBody), map[string]string{
		"Authorization": disneyAuthHeader,
		"Content-Type":  "application/json",
	}, 256<<10, false)
	wg.Wait()

	fallbackHome := func() bool {
		_, homeBody, fc := doServiceRequest(ctx, redirClient, http.MethodGet, homeURL, nil, nil, 512<<10, false)
		if fc != "" {
			return false
		}
		if r := normalizeRegionCode(extractQuotedField(string(homeBody), "region")); r != "" {
			result.Status = Pass
			result.Region = r
			result.Detail = "main_page"
			return true
		}
		return false
	}

	if resp != nil {
		result.HTTPStatus = resp.StatusCode
	}
	if failCode != "" {
		if !fallbackHome() {
			result.FailureCode = failCode
		}
		return
	}
	var gqlData any
	if resp.StatusCode < 200 || resp.StatusCode >= 300 || len(body) == 0 || json.Unmarshal(body, &gqlData) != nil {
		if !fallbackHome() {
			result.FailureCode = "unexpected_service_response"
		}
		return
	}
	region, hasRegion := findJSONString(gqlData, "countryCode")
	if !hasRegion {
		if !fallbackHome() {
			result.Status = Fail
			result.FailureCode = "service_region_blocked"
		}
		return
	}
	normRegion := normalizeRegionCode(region)
	if normRegion == "" {
		normRegion = strings.ToUpper(region)
	}
	result.Region = normRegion
	if normRegion == "JP" {
		result.Status = Pass
		result.Detail = "full"
		return
	}
	if unavailable {
		result.Status = Fail
		result.FailureCode = "service_region_blocked"
		return
	}
	if supported, ok := findJSONBool(gqlData, "inSupportedLocation"); ok {
		if supported {
			result.Status = Pass
			result.Detail = "full"
		} else {
			result.Status = Fail
			result.FailureCode = "service_region_blocked"
			result.Detail = "soon"
		}
		return
	}
	result.FailureCode = "unexpected_service_response"
}

func findJSONString(v any, key string) (string, bool) {
	switch cur := v.(type) {
	case map[string]any:
		if raw, ok := cur[key]; ok {
			if s, ok := raw.(string); ok && s != "" {
				return s, true
			}
		}
		for _, child := range cur {
			if s, ok := findJSONString(child, key); ok {
				return s, true
			}
		}
	case []any:
		for _, child := range cur {
			if s, ok := findJSONString(child, key); ok {
				return s, true
			}
		}
	}
	return "", false
}

func findJSONBool(v any, key string) (bool, bool) {
	switch cur := v.(type) {
	case map[string]any:
		if raw, ok := cur[key]; ok {
			if b, ok := raw.(bool); ok {
				return b, true
			}
		}
		for _, child := range cur {
			if b, ok := findJSONBool(child, key); ok {
				return b, true
			}
		}
	case []any:
		for _, child := range cur {
			if b, ok := findJSONBool(child, key); ok {
				return b, true
			}
		}
	}
	return false, false
}

// 8. Amazon Prime Video
func runPrimeVideoCheck(ctx context.Context, client *http.Client, check ServiceCheck, defaultURL string, result *ServiceResult) {
	target := effectiveTargetURL(check, defaultURL)
	c := followRedirectsClient(client, 5)
	resp, body, failCode := doServiceRequest(ctx, c, http.MethodGet, target, nil, nil, htmlMaxBodyBytes, false)
	if resp != nil {
		result.HTTPStatus = resp.StatusCode
	}
	if failCode != "" {
		result.FailureCode = failCode
		return
	}
	text := string(body)
	if strings.Contains(text, "isServiceRestricted") {
		result.Status = Fail
		result.FailureCode = "service_region_blocked"
		return
	}
	if territory := normalizeRegionCode(extractQuotedField(text, "currentTerritory")); territory != "" {
		result.Status = Pass
		result.Region = territory
		return
	}
	if status, code := serviceBodyStatus(body); status != Pass {
		result.Status = status
		result.FailureCode = code
		return
	}
	result.FailureCode = "unexpected_service_response"
}

// 9. Spotify
func runSpotifyCheck(ctx context.Context, client *http.Client, check ServiceCheck, defaultURL string, result *ServiceResult) {
	target := effectiveTargetURL(check, defaultURL)
	c := followRedirectsClient(client, 5)
	resp, body, failCode := doServiceRequest(ctx, c, http.MethodGet, target, nil, nil, 256<<10, false)
	if resp != nil {
		result.HTTPStatus = resp.StatusCode
	}
	if failCode != "" {
		result.FailureCode = failCode
		return
	}
	if resp.Request != nil && resp.Request.URL != nil {
		seg := strings.TrimPrefix(resp.Request.URL.Path, "/")
		if slash := strings.IndexByte(seg, '/'); slash >= 0 {
			seg = seg[:slash]
		}
		if seg != "" && seg != "api" {
			result.Region = normalizeRegionCode(seg)
		}
	}
	if result.Region == "" {
		result.Region = normalizeRegionCode(extractQuotedField(string(body), "countryCode"))
	}
	if st, fc, restricted := classifyRestrictedHTTPStatus(resp.StatusCode); restricted {
		result.Status = st
		result.FailureCode = fc
		return
	}
	if strings.Contains(strings.ToLower(string(body)), "not available in your country") {
		result.Status = Fail
		result.FailureCode = "service_region_blocked"
		return
	}
	result.Status = Pass
}

// 10. TikTok
func runTikTokCheck(ctx context.Context, client *http.Client, check ServiceCheck, _ string, result *ServiceResult) {
	traceURL := resolveServiceEndpoint(check.URL, "https://www.tiktok.com/cdn-cgi/trace", "/cdn-cgi/trace")
	homeURL := resolveServiceEndpoint(check.URL, "https://www.tiktok.com/", "/")
	c := followRedirectsClient(client, 5)

	classifyTikTok := func(rawURL string) (Status, string, string, int) {
		resp, body, fc := doServiceRequest(ctx, c, http.MethodGet, rawURL, nil, nil, 512<<10, false)
		statusCode := 0
		if resp != nil {
			statusCode = resp.StatusCode
		}
		if fc != "" {
			return Unknown, fc, "", statusCode
		}
		text := string(body)
		region := normalizeRegionCode(extractQuotedField(text, "region"))
		if region == "" {
			region = parseCloudflareTraceLoc(body)
		}
		if st, code, restricted := classifyRestrictedHTTPStatus(resp.StatusCode); restricted {
			return st, code, region, statusCode
		}
		lower := strings.ToLower(text)
		for _, blocked := range []string{"access denied", "not available in your region", "tiktok is not available"} {
			if strings.Contains(lower, blocked) {
				return Fail, "service_region_blocked", region, statusCode
			}
		}
		return Pass, "", region, statusCode
	}

	st, fc, region, httpStatus := classifyTikTok(traceURL)
	if region == "" || st == Unknown {
		fbSt, fbFC, fbRegion, fbHTTP := classifyTikTok(homeURL)
		if st != Fail {
			st, fc = fbSt, fbFC
			if fbHTTP != 0 {
				httpStatus = fbHTTP
			}
		}
		if region == "" {
			region = fbRegion
		}
	}
	result.Status = st
	result.FailureCode = fc
	result.Region = region
	result.HTTPStatus = httpStatus
}

// 11. Bahamut Anime (动画疯)
func runBahamutCheck(ctx context.Context, client *http.Client, check ServiceCheck, _ string, result *ServiceResult) {
	deviceURL := resolveServiceEndpoint(check.URL, "https://ani.gamer.com.tw/ajax/getdeviceid.php", "/ajax/getdeviceid.php")
	tokenBase := resolveServiceEndpoint(check.URL, "https://ani.gamer.com.tw/ajax/token.php", "/ajax/token.php")
	homeURL := resolveServiceEndpoint(check.URL, "https://ani.gamer.com.tw/", "/")
	headers := map[string]string{"User-Agent": bahamutChromeUA}
	c := followRedirectsClient(client, 5)

	resp, body, failCode := doServiceRequest(ctx, c, http.MethodGet, deviceURL, nil, headers, defaultMaxBodyBytes, false)
	if resp != nil {
		result.HTTPStatus = resp.StatusCode
	}
	if failCode != "" {
		result.FailureCode = failCode
		return
	}
	var dev struct {
		DeviceID string `json:"deviceid"`
	}
	if json.Unmarshal(body, &dev) != nil || dev.DeviceID == "" {
		result.FailureCode = "unexpected_service_response"
		return
	}

	tokenURL := tokenBase + "?adID=89422&sn=37783&device=" + url.QueryEscape(dev.DeviceID)
	resp, body, failCode = doServiceRequest(ctx, c, http.MethodGet, tokenURL, nil, headers, defaultMaxBodyBytes, false)
	if resp != nil {
		result.HTTPStatus = resp.StatusCode
	}
	if failCode != "" {
		result.FailureCode = failCode
		return
	}
	if !strings.Contains(string(body), "animeSn") {
		result.Status = Fail
		result.FailureCode = "service_region_blocked"
		return
	}
	result.Status = Pass
	if _, homeBody, fc := doServiceRequest(ctx, c, http.MethodGet, homeURL, nil, headers, 512<<10, false); fc == "" {
		if _, rest, ok := strings.Cut(string(homeBody), `data-geo="`); ok {
			if code, _, ok := strings.Cut(rest, `"`); ok {
				result.Region = normalizeRegionCode(code)
			}
		}
	}
}

// 12 & 13. Bilibili Mainland / HK-MO-TW
func runBilibiliCNCheck(ctx context.Context, client *http.Client, check ServiceCheck, defaultURL string, result *ServiceResult) {
	runBilibiliCheck(ctx, client, effectiveTargetURL(check, defaultURL), "CN", result)
}

func runBilibiliHKTWCheck(ctx context.Context, client *http.Client, check ServiceCheck, defaultURL string, result *ServiceResult) {
	runBilibiliCheck(ctx, client, effectiveTargetURL(check, defaultURL), "", result)
}

func runBilibiliCheck(ctx context.Context, client *http.Client, target, defaultRegion string, result *ServiceResult) {
	resp, body, failCode := doServiceRequest(ctx, client, http.MethodGet, target, nil, nil, defaultMaxBodyBytes, false)
	if resp != nil {
		result.HTTPStatus = resp.StatusCode
	}
	if failCode != "" {
		result.FailureCode = failCode
		return
	}
	var parsed struct {
		Code *int64 `json:"code"`
	}
	if json.Unmarshal(body, &parsed) != nil || parsed.Code == nil {
		result.FailureCode = "unexpected_service_response"
		return
	}
	switch *parsed.Code {
	case 0:
		result.Status = Pass
		result.Region = defaultRegion
	case -10403:
		result.Status = Fail
		result.FailureCode = "service_region_blocked"
	default:
		result.FailureCode = "unexpected_service_response"
	}
}
