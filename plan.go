package nodequality

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/xiecang/node-quality/v2/engine"
	"github.com/xiecang/node-quality/v2/filter"
)

const (
	MetricVersion    = 2
	MaxServiceChecks = 20
	MaxIPChecks      = 3
)

type ServiceCheck struct {
	Kind ServiceKind `json:"kind" yaml:"kind"`
	URL  string      `json:"url,omitempty" yaml:"url,omitempty"`
}

// IPCheck configures one egress IP intelligence provider.
// When APIKey or APIKeyEnv is set (or Direct is true), queries bypass the proxy
// node and execute directly so credentials never traverse untrusted proxies.
type IPCheck struct {
	Kind      IPProviderKind `json:"kind,omitempty" yaml:"kind,omitempty"`
	URL       string         `json:"url,omitempty" yaml:"url,omitempty"`
	APIKey    string         `json:"-" yaml:"api_key,omitempty"`
	APIKeyEnv string         `json:"api_key_env,omitempty" yaml:"api_key_env,omitempty"`
	Direct    bool           `json:"direct,omitempty" yaml:"direct,omitempty"`
}

type AIPlan struct {
	Concurrency    int           `json:"concurrency" yaml:"concurrency"`
	CandidateLimit int           `json:"candidate_limit" yaml:"candidate_limit"`
	Duration       time.Duration `json:"duration" yaml:"duration"`
	RetestInterval time.Duration `json:"retest_interval" yaml:"retest_interval"`
	Validity       time.Duration `json:"validity" yaml:"validity"`
}

type IPCacheKey struct {
	IP            string
	Family        int
	Provider      string
	CheckRevision string
}

type Plan struct {
	Filter              string                                                    `json:"filter,omitempty" yaml:"filter"`
	TargetSelector      *filter.Selector                                          `json:"-" yaml:"-"`
	preparedFilter      string                                                    `json:"-" yaml:"-"`
	hasPreparedFilter   bool                                                      `json:"-" yaml:"-"`
	GeneralEvidence     map[string]Report                                         `json:"-" yaml:"-"`
	ServiceEvidence     map[string]map[string]ServiceResult                       `json:"-" yaml:"-"`
	ServiceChecks       map[string]ServiceCheck                                   `json:"service_checks,omitempty" yaml:"service_checks"`
	ServiceCacheTTL     time.Duration                                             `json:"service_cache_ttl,omitempty" yaml:"service_cache_ttl"`
	ExitIPURL           string                                                    `json:"exit_ip_url,omitempty" yaml:"exit_ip_url"`
	LookupIP            func(context.Context, IPCacheKey) (IPResult, bool, error) `json:"-" yaml:"-"`
	SaveIP              func(context.Context, IPResult) error                     `json:"-" yaml:"-"`
	TargetKeys          []string                                                  `json:"target_keys,omitempty" yaml:"-"`
	Core                engine.Core                                               `json:"core" yaml:"core"`
	Profile             Profile                                                   `json:"profile" yaml:"profile"`
	ProbeURL            string                                                    `json:"probe_url" yaml:"probe_url"`
	DownloadURL         string                                                    `json:"download_url,omitempty" yaml:"download_url,omitempty"`
	ProbeToken          string                                                    `json:"-" yaml:"probe_token"`
	DownloadBytes       int64                                                     `json:"download_bytes" yaml:"download_bytes"`
	DownloadConcurrency int                                                       `json:"download_concurrency" yaml:"download_concurrency"`
	SampleWindow        time.Duration                                             `json:"sample_window" yaml:"sample_window"`
	ProbeTimeout        time.Duration                                             `json:"probe_timeout" yaml:"probe_timeout"`
	LivenessConcurrency int                                                       `json:"liveness_concurrency" yaml:"liveness_concurrency"`
	AI                  AIPlan                                                    `json:"ai" yaml:"ai"`
	IPProviders         map[string]string                                         `json:"ip_providers,omitempty" yaml:"ip_providers"`
	IPChecks            map[string]IPCheck                                        `json:"ip_checks,omitempty" yaml:"ip_checks"`
	DirectHTTPClient    *http.Client                                              `json:"-" yaml:"-"`
	ProbeTLSConfig      *tls.Config                                               `json:"-" yaml:"-"`
	WorkerID            string                                                    `json:"worker_id" yaml:"worker_id"`
	Environment         string                                                    `json:"environment" yaml:"environment"`
}

func DefaultPlan() Plan {
	return Plan{
		ServiceChecks: map[string]ServiceCheck{
			"OpenAI-Android": {Kind: ServiceOpenAIMobile, URL: "https://android.chat.openai.com"},
			"OpenAI-iOS":     {Kind: ServiceOpenAIMobile, URL: "https://ios.chat.openai.com/"},
			"Imgur":          {Kind: ServiceImgur, URL: "https://i.imgur.com/hI88z6W.jpeg"},
			"Anthropic":      {Kind: ServiceAnthropic, URL: "https://api.anthropic.com/v1/models"},
		},
		ExitIPURL:           "https://api.ipify.org?format=json",
		Core:                engine.Mihomo,
		Profile:             ProfileGeneral,
		DownloadBytes:       50 << 20,
		DownloadConcurrency: 5,
		SampleWindow:        15 * time.Second,
		ProbeTimeout:        10 * time.Second,
		LivenessConcurrency: 64,
		AI: AIPlan{
			Concurrency:    5,
			CandidateLimit: 50,
			Duration:       180 * time.Second,
			RetestInterval: 2 * time.Hour,
			Validity:       6 * time.Hour,
		},
	}
}

func PreparePlan(plan Plan) (Plan, error) {
	if err := ValidatePlan(plan); err != nil {
		return plan, err
	}
	selector, err := filter.Compile(filter.Options{
		Filter: plan.Filter,
	})
	if err != nil {
		return plan, err
	}
	plan.TargetSelector = selector
	plan.preparedFilter = plan.Filter
	plan.hasPreparedFilter = true
	return plan, nil
}

func ValidatePlan(plan Plan) error {
	if !plan.Core.Valid() {
		return errors.New("unsupported core")
	}
	if !plan.Profile.Valid() {
		return errors.New("profile must be general, ai, availability, or services")
	}
	if plan.ProbeTimeout <= 0 || plan.ProbeTimeout > time.Minute || plan.LivenessConcurrency < 1 || plan.LivenessConcurrency > 128 {
		return errors.New("invalid liveness limits")
	}
	if err := validateServiceChecks(plan); err != nil {
		return err
	}
	if plan.ServiceCacheTTL < 0 || plan.ServiceCacheTTL > 7*24*time.Hour {
		return errors.New("invalid service cache TTL")
	}
	if plan.Profile == ProfileServices {
		return validateIPChecks(plan)
	}
	address, err := url.Parse(plan.ProbeURL)
	if err != nil || address.Host == "" || (address.Scheme != "https" && address.Scheme != "http") {
		return errors.New("valid probe_url required")
	}
	if plan.Profile == ProfileAvailability {
		return nil
	}
	if err := validateIPChecks(plan); err != nil {
		return err
	}
	if raw := strings.TrimSpace(plan.DownloadURL); raw != "" {
		sample := strings.ReplaceAll(raw, "{bytes}", "1024")
		dlAddr, err := url.Parse(sample)
		if err != nil || dlAddr.Host == "" || (dlAddr.Scheme != "https" && dlAddr.Scheme != "http") {
			return errors.New("valid download_url required")
		}
	}
	if plan.DownloadBytes <= 0 || plan.DownloadBytes > 256<<20 || plan.DownloadConcurrency < 1 || plan.DownloadConcurrency > 32 || plan.SampleWindow <= 0 || plan.SampleWindow > time.Minute {
		return errors.New("invalid download limits")
	}
	if plan.Profile == ProfileAI && (plan.AI.Concurrency < 1 || plan.AI.Concurrency > 32 || plan.AI.Duration <= 0 || plan.AI.Duration > 10*time.Minute || plan.AI.Validity <= 0 || plan.AI.Validity > 6*time.Hour || plan.AI.CandidateLimit < 1 || plan.AI.CandidateLimit > 200 || plan.AI.RetestInterval <= 0) {
		return errors.New("invalid AI limits")
	}
	return nil
}

func isValidEnvVarName(name string) bool {
	if name == "" || len(name) > 128 {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		letter := (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '_'
		digit := c >= '0' && c <= '9'
		if i == 0 && !letter {
			return false
		}
		if i > 0 && !letter && !digit {
			return false
		}
	}
	return true
}

func effectiveIPChecks(plan Plan) map[string]IPCheck {
	if len(plan.IPChecks) == 0 && len(plan.IPProviders) == 0 {
		return nil
	}
	merged := make(map[string]IPCheck, len(plan.IPChecks)+len(plan.IPProviders))
	for name, rawURL := range plan.IPProviders {
		merged[name] = IPCheck{
			Kind: inferIPProviderKind(rawURL),
			URL:  rawURL,
		}
	}
	for name, check := range plan.IPChecks {
		if check.Kind == "" {
			if check.URL != "" {
				check.Kind = inferIPProviderKind(check.URL)
			} else if inferred, ok := ParseIPProviderKind(name); ok {
				check.Kind = inferred
			}
		}
		merged[name] = check
	}
	return merged
}

func validateIPChecks(plan Plan) error {
	merged := effectiveIPChecks(plan)
	if len(merged) > MaxIPChecks {
		return errors.New("at most three IP providers per plan")
	}
	names := make(map[string]bool, len(merged))
	for name, check := range merged {
		lower := strings.ToLower(strings.TrimSpace(name))
		if name == "" || len(name) > 64 || names[lower] {
			return errors.New("duplicate or invalid IP provider ID")
		}
		names[lower] = true
		spec, ok := lookupIPProviderSpec(check.Kind)
		if !ok {
			return errors.New("unsupported IP provider kind")
		}
		if check.APIKeyEnv != "" && !isValidEnvVarName(check.APIKeyEnv) {
			return errors.New("invalid IP provider api_key_env")
		}
		if check.Direct && check.URL == "" && spec.DirectDefaultURL == "" && !strings.Contains(spec.DefaultURL, "{ip}") {
			return errors.New("IP provider does not support direct mode without an explicit {ip} URL")
		}
		if check.URL == "" {
			if spec.RequireURL {
				return errors.New("invalid IP provider URL")
			}
			continue
		}
		sanitized := strings.ReplaceAll(check.URL, "{ip}", "8.8.8.8")
		u, err := url.Parse(sanitized)
		if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
			return errors.New("invalid IP provider URL")
		}
	}
	return nil
}

func effectiveIPCheckDirect(check IPCheck, spec ipProviderSpec) bool {
	hasKeyRef := strings.TrimSpace(check.APIKey) != "" || strings.TrimSpace(check.APIKeyEnv) != ""
	return check.Direct || spec.ForceDirect || (hasKeyRef && spec.ForceDirectWithKey)
}

// IPCheckRevision computes a compact revision hash for one IPCheck definition
// (excluding secret API keys) so IP cache entries automatically rotate on
// adapter or endpoint changes.
func IPCheckRevision(check IPCheck) string {
	kind := check.Kind
	if kind == "" {
		kind = inferIPProviderKind(check.URL)
	}
	spec, ok := lookupIPProviderSpec(kind)
	version := "v2"
	direct := check.Direct || check.APIKey != "" || check.APIKeyEnv != ""
	effectiveURL := strings.TrimSpace(check.URL)
	if ok {
		if spec.Version != "" {
			version = spec.Version
		}
		direct = effectiveIPCheckDirect(check, spec)
		if effectiveURL == "" {
			if direct && spec.DirectDefaultURL != "" {
				effectiveURL = spec.DirectDefaultURL
			} else {
				effectiveURL = spec.DefaultURL
			}
		}
	}
	mode := "proxy"
	if direct {
		mode = "direct"
	}
	sum := sha256.Sum256([]byte("ip-check-" + version + "\x00" + string(kind) + "\x00" + effectiveURL + "\x00" + mode))
	return hex.EncodeToString(sum[:8])
}

func validateServiceChecks(plan Plan) error {
	if len(plan.ServiceChecks) > MaxServiceChecks {
		return errors.New("too many optional service checks")
	}
	names := make(map[string]bool, len(plan.ServiceChecks))
	for name, check := range plan.ServiceChecks {
		lower := strings.ToLower(name)
		if name == "" || len(name) > 64 || names[lower] {
			return errors.New("duplicate or invalid service ID")
		}
		names[lower] = true
		spec, ok := lookupServiceSpec(check.Kind)
		if !ok {
			return errors.New("unsupported service checker")
		}
		if check.URL == "" {
			if spec.requireURL {
				return errors.New("invalid service check URL")
			}
			continue
		}
		u, err := url.Parse(check.URL)
		if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
			return errors.New("invalid service check URL")
		}
	}
	return nil
}

func PlanRevision(p Plan) string {
	if p.Profile == ProfileAvailability {
		content, _ := json.Marshal(struct {
			Core    engine.Core
			Probe   string
			Timeout time.Duration
			Version string
		}{p.Core, p.ProbeURL, p.ProbeTimeout, "availability-v1"})
		sum := sha256.Sum256(content)
		return hex.EncodeToString(sum[:])
	}
	if p.Profile == ProfileServices {
		content, _ := json.Marshal(struct {
			Core    engine.Core
			Checks  map[string]ServiceCheck
			Version string
		}{p.Core, p.ServiceChecks, "service-v1"})
		sum := sha256.Sum256(content)
		return hex.EncodeToString(sum[:])
	}
	input := struct {
		MetricVersion                              int
		Core                                       engine.Core
		Profile                                    Profile
		ProbeURL                                   string
		DownloadURL                                string `json:",omitempty"`
		DownloadBytes                              int64
		DownloadConcurrency                        int
		SampleWindow, ProbeTimeout, StreamDuration time.Duration
	}{
		MetricVersion,
		p.Core,
		p.Profile,
		p.ProbeURL,
		strings.TrimSpace(p.DownloadURL),
		p.DownloadBytes,
		p.DownloadConcurrency,
		p.SampleWindow,
		p.ProbeTimeout,
		0,
	}
	if p.Profile == ProfileAI {
		input.StreamDuration = p.AI.Duration
	}
	content, _ := json.Marshal(input)
	sum := sha256.Sum256(content)
	return hex.EncodeToString(sum[:])
}

func ServiceCheckRevision(check ServiceCheck) string {
	spec, ok := lookupServiceSpec(check.Kind)
	version := "v1"
	effectiveURL := check.URL
	if ok {
		if spec.version != "" {
			version = spec.version
		}
		if effectiveURL == "" {
			effectiveURL = spec.defaultURL
		}
	}
	sum := sha256.Sum256([]byte("service-check-" + version + "\x00" + string(check.Kind) + "\x00" + effectiveURL))
	return hex.EncodeToString(sum[:])
}

func MinimumStreamDuration(duration time.Duration) time.Duration {
	return duration - min(2*time.Second, duration/20)
}
