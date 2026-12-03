package nodequality

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strconv"
	"strings"
)

type ipRequestContext struct {
	ExitIP string
	APIKey string
}

type ipParsedSignal struct {
	IP          string
	Country     string
	ASN         string
	NetworkType IPNetworkType
	RiskScore   *float64
	Native      *bool
	Reputation  *float64
	Confidence  float64
}

type ipProviderSpec struct {
	Kind               IPProviderKind
	Version            string
	DefaultURL         string
	DirectDefaultURL   string
	RequireURL         bool
	RequireAPIKey      bool
	ForceDirect        bool
	ForceDirectWithKey bool
	BuildRequest       func(ctx context.Context, targetURL string, reqCtx ipRequestContext) (*http.Request, error)
	Parse              func(body []byte, reqCtx ipRequestContext) (ipParsedSignal, IPFailureCode)
}

var ipProviderRegistry = map[IPProviderKind]ipProviderSpec{
	IPProviderJSON: {
		Kind:               IPProviderJSON,
		Version:            "v2",
		RequireURL:         true,
		ForceDirectWithKey: true,
		BuildRequest:       buildStandardIPRequest,
		Parse:              parseGenericJSONIP,
	},
	IPProviderIPInfo: {
		Kind:               IPProviderIPInfo,
		Version:            "v2",
		DefaultURL:         "https://ipinfo.io/json",
		DirectDefaultURL:   "https://ipinfo.io/{ip}/json",
		ForceDirectWithKey: true,
		BuildRequest:       buildIPInfoRequest,
		Parse:              parseIPInfoIP,
	},
	IPProviderIPAPI: {
		Kind:             IPProviderIPAPI,
		Version:          "v2",
		DefaultURL:       "http://ip-api.com/json/?fields=status,message,countryCode,isp,org,as,mobile,proxy,hosting,query",
		DirectDefaultURL: "http://ip-api.com/json/{ip}?fields=status,message,countryCode,isp,org,as,mobile,proxy,hosting,query",
		BuildRequest:     buildStandardIPRequest,
		Parse:            parseIPAPIComIP,
	},
	IPProviderIPPure: {
		Kind:         IPProviderIPPure,
		Version:      "v2",
		DefaultURL:   "https://my.ippure.com/v1/info",
		BuildRequest: buildStandardIPRequest,
		Parse:        parseIPPureIP,
	},
	IPProviderProxyCheck: {
		Kind:               IPProviderProxyCheck,
		Version:            "v3",
		DefaultURL:         "https://proxycheck.io/v2/{ip}?vpn=1&asn=1&risk=1",
		DirectDefaultURL:   "https://proxycheck.io/v2/{ip}?vpn=1&asn=1&risk=1",
		ForceDirectWithKey: true,
		BuildRequest:       buildQueryKeyIPRequest("key"),
		Parse:              parseProxyCheckIP,
	},
	IPProviderIPAPIIs: {
		Kind:               IPProviderIPAPIIs,
		Version:            "v2",
		DefaultURL:         "https://api.ipapi.is/",
		DirectDefaultURL:   "https://api.ipapi.is/?q={ip}",
		ForceDirectWithKey: true,
		BuildRequest:       buildQueryKeyIPRequest("key"),
		Parse:              parseIPAPIIsIP,
	},
	IPProviderScamalytics: {
		Kind:               IPProviderScamalytics,
		Version:            "v2",
		RequireURL:         true,
		RequireAPIKey:      true,
		ForceDirect:        true,
		ForceDirectWithKey: true,
		BuildRequest:       buildScamalyticsRequest,
		Parse:              parseScamalyticsIP,
	},
}

// IPCheckKinds returns all supported built-in IP intelligence adapter kinds in sorted order.
func IPCheckKinds() []IPProviderKind {
	kinds := make([]IPProviderKind, 0, len(ipProviderRegistry))
	for k := range ipProviderRegistry {
		kinds = append(kinds, k)
	}
	sort.Slice(kinds, func(i, j int) bool { return kinds[i] < kinds[j] })
	return kinds
}

// BuiltinIPChecks returns the default zero-key multi-source IP quality detection suite.
func BuiltinIPChecks() map[string]IPCheck {
	return map[string]IPCheck{
		"ippure":     {Kind: IPProviderIPPure},
		"proxycheck": {Kind: IPProviderProxyCheck},
		"ip-api":     {Kind: IPProviderIPAPI},
	}
}

func lookupIPProviderSpec(kind IPProviderKind) (ipProviderSpec, bool) {
	spec, ok := ipProviderRegistry[kind]
	return spec, ok
}

func inferIPProviderKind(rawURL string) IPProviderKind {
	parsed, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return IPProviderJSON
	}
	host := strings.ToLower(parsed.Hostname())
	switch {
	case host == "ipinfo.io" || strings.HasSuffix(host, ".ipinfo.io"):
		return IPProviderIPInfo
	case host == "ip-api.com" || strings.HasSuffix(host, ".ip-api.com"):
		return IPProviderIPAPI
	case host == "ippure.com" || strings.HasSuffix(host, ".ippure.com"):
		return IPProviderIPPure
	case host == "proxycheck.io" || strings.HasSuffix(host, ".proxycheck.io"):
		return IPProviderProxyCheck
	case host == "ipapi.is" || strings.HasSuffix(host, ".ipapi.is"):
		return IPProviderIPAPIIs
	case host == "scamalytics.com" || strings.HasSuffix(host, ".scamalytics.com"):
		return IPProviderScamalytics
	default:
		return IPProviderJSON
	}
}

func buildStandardIPRequest(ctx context.Context, targetURL string, _ ipRequestContext) (*http.Request, error) {
	return http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
}

func buildQueryKeyIPRequest(param string) func(context.Context, string, ipRequestContext) (*http.Request, error) {
	return func(ctx context.Context, targetURL string, reqCtx ipRequestContext) (*http.Request, error) {
		if reqCtx.APIKey != "" {
			u, err := url.Parse(targetURL)
			if err != nil {
				return nil, err
			}
			q := u.Query()
			if q.Get(param) == "" {
				q.Set(param, reqCtx.APIKey)
				u.RawQuery = q.Encode()
			}
			targetURL = u.String()
		}
		return http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	}
}

func buildIPInfoRequest(ctx context.Context, targetURL string, reqCtx ipRequestContext) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return nil, err
	}
	if reqCtx.APIKey != "" {
		req.Header.Set("Authorization", "Bearer "+reqCtx.APIKey)
	}
	return req, nil
}

func buildScamalyticsRequest(ctx context.Context, targetURL string, reqCtx ipRequestContext) (*http.Request, error) {
	u, err := url.Parse(targetURL)
	if err != nil {
		return nil, err
	}
	q := u.Query()
	if reqCtx.ExitIP != "" && q.Get("ip") == "" && !strings.Contains(targetURL, reqCtx.ExitIP) {
		q.Set("ip", reqCtx.ExitIP)
	}
	if reqCtx.APIKey != "" && q.Get("key") == "" {
		q.Set("key", reqCtx.APIKey)
	}
	u.RawQuery = q.Encode()
	return http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
}

// flexString decodes JSON string or number values into a trimmed string.
type flexString string

func (f *flexString) UnmarshalJSON(data []byte) error {
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" || trimmed == "null" {
		*f = ""
		return nil
	}
	var s string
	if err := json.Unmarshal(data, &s); err == nil {
		*f = flexString(strings.TrimSpace(s))
		return nil
	}
	var n json.Number
	if err := json.Unmarshal(data, &n); err == nil {
		*f = flexString(strings.TrimSpace(n.String()))
		return nil
	}
	return fmt.Errorf("expected string or number")
}

// flexFloat decodes JSON number or numeric string values into a float64 pointer.
type flexFloat struct {
	Value float64
	Valid bool
}

func (f *flexFloat) UnmarshalJSON(data []byte) error {
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" || trimmed == "null" {
		return nil
	}
	var v float64
	if err := json.Unmarshal(data, &v); err == nil && !math.IsNaN(v) && !math.IsInf(v, 0) {
		f.Value, f.Valid = v, true
		return nil
	}
	var s string
	if err := json.Unmarshal(data, &s); err == nil {
		s = strings.TrimSpace(s)
		if s == "" {
			return nil
		}
		if parsed, parseErr := strconv.ParseFloat(s, 64); parseErr == nil && !math.IsNaN(parsed) && !math.IsInf(parsed, 0) {
			f.Value, f.Valid = parsed, true
			return nil
		}
	}
	return nil
}

func floatPtr(v float64) *float64 { return &v }
func boolPtr(v bool) *bool        { return &v }

func clampScore(v float64) float64 {
	if v < 0 {
		return 0
	}
	if v > 100 {
		return 100
	}
	return math.Round(v*100) / 100
}

func formatASN(asn, org string) string {
	asn = strings.TrimSpace(asn)
	org = strings.TrimSpace(org)
	if asn != "" && !strings.HasPrefix(strings.ToUpper(asn), "AS") {
		if _, err := strconv.Atoi(asn); err == nil {
			asn = "AS" + asn
		}
	}
	if asn != "" && org != "" {
		if strings.HasPrefix(strings.ToUpper(org), strings.ToUpper(asn)) {
			return org
		}
		return asn + " " + org
	}
	if asn != "" {
		return asn
	}
	return org
}

func parseLeadingFloat(raw string) (float64, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0, false
	}
	field := strings.Fields(raw)[0]
	v, err := strconv.ParseFloat(field, 64)
	if err != nil || math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
		return 0, false
	}
	return v, true
}

func parseGenericJSONIP(body []byte, _ ipRequestContext) (ipParsedSignal, IPFailureCode) {
	var data struct {
		IP             string     `json:"ip"`
		Query          string     `json:"query"`
		Country        string     `json:"country"`
		CountryCode    string     `json:"country_code"`
		CountryCodeCam string     `json:"countryCode"`
		ASN            flexString `json:"asn"`
		Org            string     `json:"org"`
		AS             string     `json:"as"`
		NetworkType    string     `json:"network_type"`
		RiskScore      *float64   `json:"risk_score"`
		Native         *bool      `json:"native"`
		Reputation     *float64   `json:"reputation"`
		Confidence     float64    `json:"confidence"`
	}
	if err := json.Unmarshal(body, &data); err != nil {
		return ipParsedSignal{}, IPFailureInvalidResponse
	}
	ip := data.IP
	if ip == "" {
		ip = data.Query
	}
	country := data.CountryCode
	if country == "" {
		country = data.CountryCodeCam
	}
	if country == "" {
		country = data.Country
	}
	asn := formatASN(string(data.ASN), data.Org)
	if asn == "" {
		asn = data.AS
	}
	sig := ipParsedSignal{
		IP:          ip,
		Country:     country,
		ASN:         asn,
		NetworkType: NormalizeIPNetworkType(data.NetworkType),
		Native:      data.Native,
	}
	if data.RiskScore != nil && !math.IsNaN(*data.RiskScore) && !math.IsInf(*data.RiskScore, 0) && *data.RiskScore >= 0 && *data.RiskScore <= 100 {
		sig.RiskScore = floatPtr(clampScore(*data.RiskScore))
	}
	if data.Reputation != nil && !math.IsNaN(*data.Reputation) && !math.IsInf(*data.Reputation, 0) && *data.Reputation >= 0 && *data.Reputation <= 100 && !math.IsNaN(data.Confidence) && data.Confidence >= 0 && data.Confidence <= 1 {
		sig.Reputation = floatPtr(clampScore(*data.Reputation))
		sig.Confidence = data.Confidence
	}
	return sig, IPFailureNone
}

func parseIPInfoIP(body []byte, _ ipRequestContext) (ipParsedSignal, IPFailureCode) {
	var data struct {
		IP          string     `json:"ip"`
		Country     string     `json:"country"`
		CountryCode string     `json:"country_code"`
		Org         string     `json:"org"`
		ASN         flexString `json:"asn"`
		ASName      string     `json:"as_name"`
		IsHosting   *bool      `json:"is_hosting"`
		IsAnonymous *bool      `json:"is_anonymous"`
		Privacy     *struct {
			VPN     bool `json:"vpn"`
			Proxy   bool `json:"proxy"`
			Tor     bool `json:"tor"`
			Relay   bool `json:"relay"`
			Hosting bool `json:"hosting"`
		} `json:"privacy"`
	}
	if err := json.Unmarshal(body, &data); err != nil {
		return ipParsedSignal{}, IPFailureInvalidResponse
	}
	country := data.CountryCode
	if country == "" {
		country = data.Country
	}
	asn := formatASN(string(data.ASN), data.ASName)
	if asn == "" {
		asn = data.Org
	}
	sig := ipParsedSignal{
		IP:      data.IP,
		Country: country,
		ASN:     asn,
	}
	// Free IPinfo responses omit privacy/hosting flags; never fabricate reputation without signal.
	switch {
	case data.Privacy != nil:
		switch {
		case data.Privacy.Tor:
			sig.NetworkType = IPNetworkTor
			sig.RiskScore, sig.Reputation = floatPtr(95), floatPtr(5)
		case data.Privacy.VPN:
			sig.NetworkType = IPNetworkVPN
			sig.RiskScore, sig.Reputation = floatPtr(75), floatPtr(25)
		case data.Privacy.Proxy || data.Privacy.Relay:
			sig.NetworkType = IPNetworkProxy
			sig.RiskScore, sig.Reputation = floatPtr(75), floatPtr(25)
		case data.Privacy.Hosting:
			sig.NetworkType = IPNetworkHosting
			sig.RiskScore, sig.Reputation = floatPtr(50), floatPtr(50)
		default:
			sig.NetworkType = IPNetworkISP
			sig.RiskScore, sig.Reputation = floatPtr(20), floatPtr(80)
		}
		sig.Confidence = 0.65
	case data.IsAnonymous != nil || data.IsHosting != nil:
		switch {
		case data.IsAnonymous != nil && *data.IsAnonymous:
			sig.NetworkType = IPNetworkProxy
			sig.RiskScore, sig.Reputation = floatPtr(75), floatPtr(25)
		case data.IsHosting != nil && *data.IsHosting:
			sig.NetworkType = IPNetworkHosting
			sig.RiskScore, sig.Reputation = floatPtr(50), floatPtr(50)
		default:
			sig.NetworkType = IPNetworkISP
			sig.RiskScore, sig.Reputation = floatPtr(20), floatPtr(80)
		}
		sig.Confidence = 0.65
	}
	return sig, IPFailureNone
}

func parseIPAPIComIP(body []byte, _ ipRequestContext) (ipParsedSignal, IPFailureCode) {
	var data struct {
		Status      string `json:"status"`
		Message     string `json:"message"`
		Query       string `json:"query"`
		CountryCode string `json:"countryCode"`
		ISP         string `json:"isp"`
		Org         string `json:"org"`
		AS          string `json:"as"`
		Mobile      *bool  `json:"mobile"`
		Proxy       *bool  `json:"proxy"`
		Hosting     *bool  `json:"hosting"`
	}
	if err := json.Unmarshal(body, &data); err != nil {
		return ipParsedSignal{}, IPFailureInvalidResponse
	}
	if data.Status != "" && !strings.EqualFold(data.Status, "success") {
		if strings.Contains(strings.ToLower(data.Message), "limit") {
			return ipParsedSignal{}, IPFailureRateLimited
		}
		return ipParsedSignal{}, IPFailureInvalidResponse
	}
	asn := strings.TrimSpace(data.AS)
	if asn == "" {
		asn = strings.TrimSpace(data.Org)
	}
	if asn == "" {
		asn = strings.TrimSpace(data.ISP)
	}
	sig := ipParsedSignal{
		IP:      data.Query,
		Country: data.CountryCode,
		ASN:     asn,
	}
	if data.Proxy != nil || data.Hosting != nil || data.Mobile != nil {
		switch {
		case data.Proxy != nil && *data.Proxy:
			sig.NetworkType = IPNetworkProxy
			sig.RiskScore, sig.Reputation = floatPtr(80), floatPtr(20)
		case data.Hosting != nil && *data.Hosting:
			sig.NetworkType = IPNetworkHosting
			sig.RiskScore, sig.Reputation = floatPtr(50), floatPtr(50)
		case data.Mobile != nil && *data.Mobile:
			sig.NetworkType = IPNetworkMobile
			sig.RiskScore, sig.Reputation = floatPtr(15), floatPtr(85)
		default:
			sig.NetworkType = IPNetworkResidential
			sig.RiskScore, sig.Reputation = floatPtr(18), floatPtr(82)
		}
		// Coarse booleans over plain HTTP: useful baseline without drowning fine-grained risk APIs.
		sig.Confidence = 0.45
	}
	return sig, IPFailureNone
}

func parseIPPureIP(body []byte, _ ipRequestContext) (ipParsedSignal, IPFailureCode) {
	var data struct {
		IP             string     `json:"ip"`
		ASN            flexString `json:"asn"`
		ASOrganization string     `json:"asOrganization"`
		CountryCode    string     `json:"countryCode"`
		CountryCodeAlt string     `json:"country_code"`
		FraudScore     flexFloat  `json:"fraudScore"`
		IsResidential  *bool      `json:"isResidential"`
		IsBroadcast    *bool      `json:"isBroadcast"`
		IsDataCenter   *bool      `json:"isDataCenter"`
	}
	if err := json.Unmarshal(body, &data); err != nil {
		return ipParsedSignal{}, IPFailureInvalidResponse
	}
	country := data.CountryCode
	if country == "" {
		country = data.CountryCodeAlt
	}
	sig := ipParsedSignal{
		IP:      data.IP,
		Country: country,
		ASN:     formatASN(string(data.ASN), data.ASOrganization),
	}
	if data.IsBroadcast != nil {
		sig.Native = boolPtr(!*data.IsBroadcast)
	}
	switch {
	case data.IsResidential != nil && *data.IsResidential:
		sig.NetworkType = IPNetworkResidential
	case data.IsDataCenter != nil && *data.IsDataCenter:
		sig.NetworkType = IPNetworkHosting
	case data.IsResidential != nil && !*data.IsResidential:
		sig.NetworkType = IPNetworkHosting
	}
	if data.FraudScore.Valid && data.FraudScore.Value >= 0 && data.FraudScore.Value <= 100 {
		risk := clampScore(data.FraudScore.Value)
		sig.RiskScore = floatPtr(risk)
		sig.Reputation = floatPtr(clampScore(100 - risk))
		sig.Confidence = 0.80
	} else if sig.NetworkType != IPNetworkUnknown {
		broadcast := data.IsBroadcast != nil && *data.IsBroadcast
		var rep float64
		switch {
		case sig.NetworkType == IPNetworkResidential && !broadcast:
			rep = 85
		case sig.NetworkType == IPNetworkResidential && broadcast:
			rep = 72
		case !broadcast:
			rep = 55
		default:
			rep = 42
		}
		sig.Reputation = floatPtr(rep)
		sig.RiskScore = floatPtr(clampScore(100 - rep))
		sig.Confidence = 0.45
	}
	return sig, IPFailureNone
}

func parseProxyCheckIP(body []byte, reqCtx ipRequestContext) (ipParsedSignal, IPFailureCode) {
	var envelope map[string]json.RawMessage
	if err := json.Unmarshal(body, &envelope); err != nil {
		return ipParsedSignal{}, IPFailureInvalidResponse
	}
	var status, message string
	if raw, ok := envelope["status"]; ok {
		_ = json.Unmarshal(raw, &status)
	}
	if raw, ok := envelope["message"]; ok {
		_ = json.Unmarshal(raw, &message)
	}
	lowerStatus := strings.ToLower(strings.TrimSpace(status))
	if lowerStatus != "" && lowerStatus != "ok" && lowerStatus != "warning" {
		lowerMsg := strings.ToLower(message)
		if strings.Contains(lowerMsg, "exhausted") || strings.Contains(lowerMsg, "limit") || strings.Contains(lowerMsg, "throttl") || strings.Contains(lowerMsg, "queries") {
			return ipParsedSignal{}, IPFailureRateLimited
		}
		return ipParsedSignal{}, IPFailureInvalidResponse
	}

	var matchedIP string
	var payload json.RawMessage
	if reqCtx.ExitIP != "" {
		if raw, ok := envelope[reqCtx.ExitIP]; ok {
			matchedIP, payload = reqCtx.ExitIP, raw
		}
	}
	if len(payload) == 0 {
		for k, raw := range envelope {
			if k == "status" || k == "message" || k == "node" || k == "query time" {
				continue
			}
			if _, err := netip.ParseAddr(k); err == nil {
				matchedIP, payload = k, raw
				break
			}
		}
	}
	if len(payload) == 0 {
		return ipParsedSignal{}, IPFailureInvalidResponse
	}

	var entry struct {
		ASN      flexString `json:"asn"`
		Provider string     `json:"provider"`
		ISOCode  string     `json:"isocode"`
		Proxy    string     `json:"proxy"`
		Type     string     `json:"type"`
		Risk     flexFloat  `json:"risk"`
	}
	if err := json.Unmarshal(payload, &entry); err != nil {
		return ipParsedSignal{}, IPFailureInvalidResponse
	}
	isProxy := strings.EqualFold(strings.TrimSpace(entry.Proxy), "yes")
	netType := NormalizeIPNetworkType(entry.Type)
	if netType == IPNetworkUnknown && isProxy {
		netType = IPNetworkProxy
	}
	sig := ipParsedSignal{
		IP:          matchedIP,
		Country:     entry.ISOCode,
		ASN:         formatASN(string(entry.ASN), entry.Provider),
		NetworkType: netType,
	}
	var rep float64
	hasScore := false
	if entry.Risk.Valid && entry.Risk.Value >= 0 && entry.Risk.Value <= 100 {
		risk := clampScore(entry.Risk.Value)
		sig.RiskScore = floatPtr(risk)
		rep = clampScore(100 - risk)
		hasScore = true
	} else if entry.Proxy != "" {
		if isProxy {
			rep = 25
		} else {
			rep = 70
		}
		hasScore = true
	}
	if hasScore {
		switch netType {
		case IPNetworkTor:
			rep = min(rep, 5)
		case IPNetworkAbuser:
			rep = min(rep, 15)
		case IPNetworkProxy, IPNetworkVPN:
			rep = min(rep, 35)
		case IPNetworkHosting:
			rep = min(rep, 60)
		}
		if isProxy {
			rep = min(rep, 35)
		}
		sig.Reputation = floatPtr(clampScore(rep))
		if sig.RiskScore == nil {
			sig.RiskScore = floatPtr(clampScore(100 - rep))
		}
		// proxycheck labels most unlisted ASNs (both residential ISPs and transit hosts)
		// as "Business" with risk=0; keep high confidence for threat/hosting/residential
		// signals and lower confidence for benign unlisted business/unknown negatives.
		conf := 0.75
		if !isProxy && (netType == IPNetworkBusiness || netType == IPNetworkUnknown) && (!entry.Risk.Valid || entry.Risk.Value <= 10) {
			conf = 0.35
		}
		sig.Confidence = conf
	}
	return sig, IPFailureNone
}

func parseIPAPIIsIP(body []byte, _ ipRequestContext) (ipParsedSignal, IPFailureCode) {
	var data struct {
		IP           string `json:"ip"`
		Error        string `json:"error"`
		IsMobile     *bool  `json:"is_mobile"`
		IsDatacenter *bool  `json:"is_datacenter"`
		IsTor        *bool  `json:"is_tor"`
		IsProxy      *bool  `json:"is_proxy"`
		IsVPN        *bool  `json:"is_vpn"`
		IsAbuser     *bool  `json:"is_abuser"`
		Location     *struct {
			CountryCode string `json:"country_code"`
		} `json:"location"`
		Company *struct {
			Name        string `json:"name"`
			Type        string `json:"type"`
			AbuserScore string `json:"abuser_score"`
		} `json:"company"`
		ASN *struct {
			ASN         flexString `json:"asn"`
			Org         string     `json:"org"`
			Type        string     `json:"type"`
			AbuserScore string     `json:"abuser_score"`
		} `json:"asn"`
	}
	if err := json.Unmarshal(body, &data); err != nil {
		return ipParsedSignal{}, IPFailureInvalidResponse
	}
	if data.Error != "" {
		lower := strings.ToLower(data.Error)
		if strings.Contains(lower, "exhausted") || strings.Contains(lower, "limit") || strings.Contains(lower, "429") {
			return ipParsedSignal{}, IPFailureRateLimited
		}
		return ipParsedSignal{}, IPFailureInvalidResponse
	}
	var country, asn string
	if data.Location != nil {
		country = data.Location.CountryCode
	}
	if data.ASN != nil {
		asn = formatASN(string(data.ASN.ASN), data.ASN.Org)
	}
	if asn == "" && data.Company != nil {
		asn = strings.TrimSpace(data.Company.Name)
	}
	sig := ipParsedSignal{
		IP:      data.IP,
		Country: country,
		ASN:     asn,
	}
	hasSecurityFlags := data.IsTor != nil || data.IsAbuser != nil || data.IsProxy != nil ||
		data.IsVPN != nil || data.IsDatacenter != nil || data.IsMobile != nil
	var abuserRatio float64
	hasAbuserScore := false
	if data.Company != nil {
		if v, ok := parseLeadingFloat(data.Company.AbuserScore); ok {
			abuserRatio, hasAbuserScore = max(abuserRatio, v), true
		}
	}
	if data.ASN != nil {
		if v, ok := parseLeadingFloat(data.ASN.AbuserScore); ok {
			abuserRatio, hasAbuserScore = max(abuserRatio, v), true
		}
	}
	// Stripped keyless responses omit security flags; return geo/ASN only without fabricating a clean score.
	if !hasSecurityFlags && !hasAbuserScore {
		return sig, IPFailureNone
	}

	companyType := ""
	if data.Company != nil {
		companyType = strings.ToLower(strings.TrimSpace(data.Company.Type))
	}
	asnType := ""
	if data.ASN != nil {
		asnType = strings.ToLower(strings.TrimSpace(data.ASN.Type))
	}
	entityType := companyType
	if entityType == "" {
		entityType = asnType
	}

	var baseRep float64
	switch {
	case data.IsTor != nil && *data.IsTor:
		sig.NetworkType, baseRep = IPNetworkTor, 5
	case data.IsAbuser != nil && *data.IsAbuser:
		sig.NetworkType, baseRep = IPNetworkAbuser, 15
	case data.IsVPN != nil && *data.IsVPN:
		sig.NetworkType, baseRep = IPNetworkVPN, 25
	case data.IsProxy != nil && *data.IsProxy:
		sig.NetworkType, baseRep = IPNetworkProxy, 25
	case (data.IsDatacenter != nil && *data.IsDatacenter) || entityType == "hosting":
		sig.NetworkType, baseRep = IPNetworkHosting, 55
	case data.IsMobile != nil && *data.IsMobile:
		sig.NetworkType, baseRep = IPNetworkMobile, 88
	case entityType == "business" || entityType == "education" || entityType == "government" || entityType == "banking":
		sig.NetworkType, baseRep = IPNetworkBusiness, 75
	case entityType == "isp" || (data.IsDatacenter != nil && !*data.IsDatacenter):
		sig.NetworkType, baseRep = IPNetworkResidential, 85
	default:
		sig.NetworkType, baseRep = IPNetworkUnknown, 60
	}
	penalty := min(30.0, abuserRatio*60.0)
	rep := clampScore(baseRep - penalty)
	sig.Reputation = floatPtr(rep)
	sig.RiskScore = floatPtr(clampScore(100 - rep))
	sig.Confidence = 0.85
	return sig, IPFailureNone
}

func parseScamalyticsIP(body []byte, _ ipRequestContext) (ipParsedSignal, IPFailureCode) {
	var data struct {
		IP     string    `json:"ip"`
		Status string    `json:"status"`
		Error  string    `json:"error"`
		Score  flexFloat `json:"score"`
		Risk   string    `json:"risk"`
	}
	if err := json.Unmarshal(body, &data); err != nil {
		return ipParsedSignal{}, IPFailureInvalidResponse
	}
	if data.Error != "" || (data.Status != "" && !strings.EqualFold(data.Status, "ok")) {
		lower := strings.ToLower(data.Error)
		if strings.Contains(lower, "credit") || strings.Contains(lower, "limit") || strings.Contains(lower, "quota") {
			return ipParsedSignal{}, IPFailureRateLimited
		}
		return ipParsedSignal{}, IPFailureInvalidResponse
	}
	if !data.Score.Valid || data.Score.Value < 0 || data.Score.Value > 100 {
		return ipParsedSignal{}, IPFailureInvalidResponse
	}
	risk := clampScore(data.Score.Value)
	return ipParsedSignal{
		IP:         data.IP,
		RiskScore:  floatPtr(risk),
		Reputation: floatPtr(clampScore(100 - risk)),
		Confidence: 0.85,
	}, IPFailureNone
}
