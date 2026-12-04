package nodequality

import (
	"strings"
	"time"

	"github.com/xiecang/node-quality/v2/engine"
)

// Profile aliases engine.Profile so callers importing nodequality share the
// exact same measurement profile enum without conversions.
type Profile = engine.Profile

const (
	ProfileGeneral      = engine.ProfileGeneral
	ProfileAI           = engine.ProfileAI
	ProfileAvailability = engine.ProfileAvailability
	ProfileServices     = engine.ProfileServices
)

// Profiles returns all canonical measurement profiles.
func Profiles() []Profile {
	return engine.Profiles()
}

// ParseProfile normalizes and validates a raw measurement profile identifier.
func ParseProfile(raw string) (Profile, bool) {
	return engine.ParseProfile(raw)
}

type Status string

const (
	Pass    Status = "pass"
	Fail    Status = "fail"
	Unknown Status = "unknown"
)

// Statuses returns all canonical measurement outcome statuses.
func Statuses() []Status {
	return []Status{Pass, Fail, Unknown}
}

// Valid reports whether s is a canonical measurement outcome status.
func (s Status) Valid() bool {
	return s == Pass || s == Fail || s == Unknown
}

type FailureOrigin string

const (
	FailureOriginNode        FailureOrigin = "node"
	FailureOriginEnvironment FailureOrigin = "environment"
	FailureOriginProbe       FailureOrigin = "probe"
	FailureOriginUnknown     FailureOrigin = "unknown"
)

// StreamProtocol identifies the transport used for AI long-stream checks.
type StreamProtocol string

const (
	StreamProtocolH1        StreamProtocol = "h1"
	StreamProtocolH2        StreamProtocol = "h2"
	StreamProtocolWebSocket StreamProtocol = "websocket"
)

// StreamProtocols returns all canonical AI stream transport protocols.
func StreamProtocols() []StreamProtocol {
	return []StreamProtocol{StreamProtocolH1, StreamProtocolH2, StreamProtocolWebSocket}
}

// Valid reports whether p is a supported AI stream transport protocol.
func (p StreamProtocol) Valid() bool {
	return p == StreamProtocolH1 || p == StreamProtocolH2 || p == StreamProtocolWebSocket
}

// StreamFailureStage identifies the lifecycle phase where a stream check failed.
type StreamFailureStage string

const (
	StreamStageNone       StreamFailureStage = ""
	StreamStageConnect    StreamFailureStage = "connect"
	StreamStageActive     StreamFailureStage = "active"
	StreamStageIdle       StreamFailureStage = "idle"
	StreamStageResume     StreamFailureStage = "resume"
	StreamStageResumed    StreamFailureStage = "resumed"
	StreamStageCompletion StreamFailureStage = "completion"
)

// StreamFailureStages returns all canonical non-empty AI stream failure stages.
func StreamFailureStages() []StreamFailureStage {
	return []StreamFailureStage{
		StreamStageConnect,
		StreamStageActive,
		StreamStageIdle,
		StreamStageResume,
		StreamStageResumed,
		StreamStageCompletion,
	}
}

// Valid reports whether s is empty or a canonical stream failure stage.
func (s StreamFailureStage) Valid() bool {
	switch s {
	case StreamStageNone, StreamStageConnect, StreamStageActive, StreamStageIdle,
		StreamStageResume, StreamStageResumed, StreamStageCompletion:
		return true
	default:
		return false
	}
}

// StreamFailureReason classifies low-level transport/framing failure causes for AI streams.
type StreamFailureReason string

const (
	StreamFailureNone            StreamFailureReason = ""
	StreamFailureCancelled       StreamFailureReason = "cancelled"
	StreamFailureTimeout         StreamFailureReason = "timeout"
	StreamFailureEOF             StreamFailureReason = "eof"
	StreamFailureConnectionReset StreamFailureReason = "connection_reset"
	StreamFailureInvalidFrame    StreamFailureReason = "invalid_frame"
	StreamFailureWebSocketClose  StreamFailureReason = "websocket_close"
	StreamFailureReadError       StreamFailureReason = "read_error"
)

// StreamFailureReasons returns all canonical non-empty AI stream failure reasons.
func StreamFailureReasons() []StreamFailureReason {
	return []StreamFailureReason{
		StreamFailureCancelled,
		StreamFailureTimeout,
		StreamFailureEOF,
		StreamFailureConnectionReset,
		StreamFailureInvalidFrame,
		StreamFailureWebSocketClose,
		StreamFailureReadError,
	}
}

// Valid reports whether r is empty or a canonical stream failure reason.
func (r StreamFailureReason) Valid() bool {
	switch r {
	case StreamFailureNone, StreamFailureCancelled, StreamFailureTimeout, StreamFailureEOF,
		StreamFailureConnectionReset, StreamFailureInvalidFrame, StreamFailureWebSocketClose,
		StreamFailureReadError:
		return true
	default:
		return false
	}
}

// DownloadEndReason describes how the bounded download measurement concluded.
type DownloadEndReason string

const (
	DownloadEndNone          DownloadEndReason = ""
	DownloadEndBudget        DownloadEndReason = "budget"
	DownloadEndPartialBudget DownloadEndReason = "partial_budget"
	DownloadEndWindow        DownloadEndReason = "window"
	DownloadEndError         DownloadEndReason = "error"
)

// DownloadEndReasons returns all canonical non-empty download termination reasons.
func DownloadEndReasons() []DownloadEndReason {
	return []DownloadEndReason{
		DownloadEndBudget,
		DownloadEndPartialBudget,
		DownloadEndWindow,
		DownloadEndError,
	}
}

// Valid reports whether r is empty or a canonical download termination reason.
func (r DownloadEndReason) Valid() bool {
	switch r {
	case DownloadEndNone, DownloadEndBudget, DownloadEndPartialBudget, DownloadEndWindow, DownloadEndError:
		return true
	default:
		return false
	}
}

// ServiceKind identifies a built-in media/AI service unlock checker.
type ServiceKind string

const (
	ServiceHTTP           ServiceKind = "http"
	ServiceImgur          ServiceKind = "imgur"
	ServiceOpenAIMobile   ServiceKind = "openai-mobile"
	ServiceAnthropic      ServiceKind = "anthropic"
	ServiceOpenAIWeb      ServiceKind = "openai-web"
	ServiceClaude         ServiceKind = "claude"
	ServiceGemini         ServiceKind = "gemini"
	ServiceMuseAI         ServiceKind = "muse-ai"
	ServiceYouTubePremium ServiceKind = "youtube-premium"
	ServiceNetflix        ServiceKind = "netflix"
	ServiceDisneyPlus     ServiceKind = "disney-plus"
	ServicePrimeVideo     ServiceKind = "prime-video"
	ServiceSpotify        ServiceKind = "spotify"
	ServiceTikTok         ServiceKind = "tiktok"
	ServiceBahamut        ServiceKind = "bahamut"
	ServiceBilibiliCN     ServiceKind = "bilibili-cn"
	ServiceBilibiliHKTW   ServiceKind = "bilibili-hk-tw"
)

// Valid reports whether k is a supported built-in service unlock checker kind.
func (k ServiceKind) Valid() bool {
	_, ok := serviceRegistry[k]
	return ok
}

// ParseServiceKind normalizes and validates a raw service checker kind identifier.
func ParseServiceKind(raw string) (ServiceKind, bool) {
	k := ServiceKind(strings.ToLower(strings.TrimSpace(raw)))
	return k, k.Valid()
}

type StreamResult struct {
	Protocol         StreamProtocol      `json:"protocol"`
	Status           Status              `json:"status"`
	FailureOrigin    FailureOrigin       `json:"failure_origin,omitempty"`
	MeasuredAt       time.Time           `json:"measured_at"`
	Duration         time.Duration       `json:"duration_ns"`
	Frames           int64               `json:"frames"`
	MaxActiveSilence time.Duration       `json:"max_active_silence_ns"`
	IdleMarkerSeen   bool                `json:"idle_marker_seen"`
	ResumeObserved   bool                `json:"resume_observed"`
	FailureCode      string              `json:"failure_code,omitempty"`
	FailureStage     StreamFailureStage  `json:"failure_stage,omitempty"`
	FailureReason    StreamFailureReason `json:"failure_reason,omitempty"`
}

type ServiceResult struct {
	CheckRevision string    `json:"check_revision,omitempty"`
	Status        Status    `json:"status"`
	MeasuredAt    time.Time `json:"measured_at"`
	HTTPStatus    int       `json:"http_status,omitempty"`
	FailureCode   string    `json:"failure_code,omitempty"`
	Region        string    `json:"region,omitempty"`
	Detail        string    `json:"detail,omitempty"`
}

type IPProviderKind string

const (
	IPProviderJSON        IPProviderKind = "json"
	IPProviderIPInfo      IPProviderKind = "ipinfo"
	IPProviderIPAPI       IPProviderKind = "ip-api"
	IPProviderIPPure      IPProviderKind = "ippure"
	IPProviderProxyCheck  IPProviderKind = "proxycheck"
	IPProviderIPAPIIs     IPProviderKind = "ipapi-is"
	IPProviderScamalytics IPProviderKind = "scamalytics"
)

// Valid reports whether k is a supported built-in IP intelligence adapter kind.
func (k IPProviderKind) Valid() bool {
	_, ok := ipProviderRegistry[k]
	return ok
}

// ParseIPProviderKind normalizes and validates a string provider kind identifier.
func ParseIPProviderKind(raw string) (IPProviderKind, bool) {
	k := IPProviderKind(strings.ToLower(strings.TrimSpace(raw)))
	return k, k.Valid()
}

type IPNetworkType string

const (
	IPNetworkUnknown     IPNetworkType = ""
	IPNetworkResidential IPNetworkType = "residential"
	IPNetworkMobile      IPNetworkType = "mobile"
	IPNetworkISP         IPNetworkType = "isp"
	IPNetworkBusiness    IPNetworkType = "business"
	IPNetworkHosting     IPNetworkType = "hosting"
	IPNetworkProxy       IPNetworkType = "proxy"
	IPNetworkVPN         IPNetworkType = "vpn"
	IPNetworkTor         IPNetworkType = "tor"
	IPNetworkAbuser      IPNetworkType = "abuser"
)

// IPNetworkTypes returns all canonical non-empty IPNetworkType enum values.
func IPNetworkTypes() []IPNetworkType {
	return []IPNetworkType{
		IPNetworkResidential,
		IPNetworkMobile,
		IPNetworkISP,
		IPNetworkBusiness,
		IPNetworkHosting,
		IPNetworkProxy,
		IPNetworkVPN,
		IPNetworkTor,
		IPNetworkAbuser,
	}
}

// Valid reports whether t is empty or a canonical IP network classification.
func (t IPNetworkType) Valid() bool {
	switch t {
	case IPNetworkUnknown, IPNetworkResidential, IPNetworkMobile, IPNetworkISP,
		IPNetworkBusiness, IPNetworkHosting, IPNetworkProxy, IPNetworkVPN,
		IPNetworkTor, IPNetworkAbuser:
		return true
	default:
		return false
	}
}

// NormalizeIPNetworkType maps provider-specific labels into the canonical IPNetworkType enum.
func NormalizeIPNetworkType(raw string) IPNetworkType {
	text := strings.ToLower(strings.TrimSpace(raw))
	if text == "" {
		return IPNetworkUnknown
	}
	switch text {
	case "residential", "home", "consumer", "fixed line isp":
		return IPNetworkResidential
	case "mobile", "cellular", "wireless":
		return IPNetworkMobile
	case "isp":
		return IPNetworkISP
	case "business", "corporate", "company", "education", "government", "banking", "commercial":
		return IPNetworkBusiness
	case "hosting", "datacenter", "data center", "dch", "idc", "server", "cloud", "cdn":
		return IPNetworkHosting
	case "proxy", "pub", "public proxy", "open proxy", "web", "web proxy", "socks", "socks4", "socks5", "http", "https", "residential proxy":
		return IPNetworkProxy
	case "vpn":
		return IPNetworkVPN
	case "tor", "onion":
		return IPNetworkTor
	case "abuser", "compromised server", "bot", "spam", "blacklisted", "malware", "inference engine":
		return IPNetworkAbuser
	}
	switch {
	case strings.Contains(text, "tor"):
		return IPNetworkTor
	case strings.Contains(text, "vpn"):
		return IPNetworkVPN
	case strings.Contains(text, "proxy") || strings.Contains(text, "socks"):
		return IPNetworkProxy
	case strings.Contains(text, "abuser") || strings.Contains(text, "compromised") || strings.Contains(text, "blacklist"):
		return IPNetworkAbuser
	case strings.Contains(text, "hosting") || strings.Contains(text, "datacenter") || strings.Contains(text, "data center") || strings.Contains(text, "dch"):
		return IPNetworkHosting
	case strings.Contains(text, "mobile") || strings.Contains(text, "cellular"):
		return IPNetworkMobile
	case strings.Contains(text, "residential"):
		return IPNetworkResidential
	case strings.Contains(text, "business") || strings.Contains(text, "corporate"):
		return IPNetworkBusiness
	case strings.Contains(text, "isp"):
		return IPNetworkISP
	default:
		return IPNetworkUnknown
	}
}

type IPFailureCode string

const (
	IPFailureNone            IPFailureCode = ""
	IPFailureUnconfigured    IPFailureCode = "unconfigured"
	IPFailureMissingExitIP   IPFailureCode = "missing_exit_ip"
	IPFailureMissingAPIKey   IPFailureCode = "missing_api_key"
	IPFailureTimeout         IPFailureCode = "timeout"
	IPFailureNetwork         IPFailureCode = "network"
	IPFailureRateLimited     IPFailureCode = "rate_limited"
	IPFailureChallenge       IPFailureCode = "challenge"
	IPFailureHTTPError       IPFailureCode = "http_error"
	IPFailureInvalidResponse IPFailureCode = "invalid_response"
	IPFailureExitIPMismatch  IPFailureCode = "exit_ip_mismatch"
	IPFailureConflict        IPFailureCode = "conflict"
	IPFailureCacheSave       IPFailureCode = "cache_save_failed"
)

// IPFailureCodes returns all canonical non-empty IPFailureCode enum values.
func IPFailureCodes() []IPFailureCode {
	return []IPFailureCode{
		IPFailureUnconfigured,
		IPFailureMissingExitIP,
		IPFailureMissingAPIKey,
		IPFailureTimeout,
		IPFailureNetwork,
		IPFailureRateLimited,
		IPFailureChallenge,
		IPFailureHTTPError,
		IPFailureInvalidResponse,
		IPFailureExitIPMismatch,
		IPFailureConflict,
		IPFailureCacheSave,
	}
}

// Valid reports whether c is empty or a canonical bounded IP probe failure code.
func (c IPFailureCode) Valid() bool {
	switch c {
	case IPFailureNone, IPFailureUnconfigured, IPFailureMissingExitIP, IPFailureMissingAPIKey,
		IPFailureTimeout, IPFailureNetwork, IPFailureRateLimited, IPFailureChallenge,
		IPFailureHTTPError, IPFailureInvalidResponse, IPFailureExitIPMismatch,
		IPFailureConflict, IPFailureCacheSave:
		return true
	default:
		return false
	}
}

type IPResult struct {
	Conflict      bool           `json:"conflict,omitempty"`
	CheckRevision string         `json:"check_revision,omitempty"`
	IP            string         `json:"ip,omitempty"`
	Family        int            `json:"family,omitempty"`
	Provider      string         `json:"provider"`
	Kind          IPProviderKind `json:"kind,omitempty"`
	Status        Status         `json:"status"`
	FailureCode   IPFailureCode  `json:"failure_code,omitempty"`
	MeasuredAt    time.Time      `json:"measured_at"`
	ExpiresAt     time.Time      `json:"expires_at"`
	Country       string         `json:"country,omitempty"`
	ASN           string         `json:"asn,omitempty"`
	NetworkType   IPNetworkType  `json:"network_type,omitempty"`
	RiskScore     *float64       `json:"risk_score,omitempty"`
	Native        *bool          `json:"native,omitempty"`
	Reputation    *float64       `json:"reputation,omitempty"`
	Confidence    float64        `json:"confidence,omitempty"`
}

type Metrics struct {
	DownloadNodeConcurrency     int               `json:"download_node_concurrency,omitempty"`
	BandwidthQueueWait          time.Duration     `json:"bandwidth_queue_wait_ns,omitzero"`
	HealthAttempts              int               `json:"health_attempts,omitzero"`
	HealthFailures              int               `json:"health_failures,omitzero"`
	ColdHealthSamples           int               `json:"cold_health_samples,omitzero"`
	ReusedHealthSamples         int               `json:"reused_health_samples,omitzero"`
	ColdHealthMedian            time.Duration     `json:"cold_health_median_ns,omitzero"`
	ReusedHealthMedian          time.Duration     `json:"reused_health_median_ns,omitzero"`
	DownloadHeadersMedian       time.Duration     `json:"download_headers_median_ns,omitzero"`
	DownloadHeaderSamples       int               `json:"download_header_samples,omitzero"`
	DownloadReusedHeaderSamples int               `json:"download_reused_header_samples,omitzero"`
	DownloadEndReason           DownloadEndReason `json:"download_end_reason,omitempty"`
	DownloadBytes               int64             `json:"download_bytes,omitzero"`
	DownloadDuration            time.Duration     `json:"download_duration_ns,omitzero"`
	GoodputBytesPerSecond       float64           `json:"goodput_bytes_per_second,omitzero"`
	RateLimitBytesPerSecond     int64             `json:"rate_limit_bytes_per_second,omitzero"`
	AggregateLimiterWait        time.Duration     `json:"aggregate_limiter_wait_ns,omitzero"`
	RateLimited                 bool              `json:"rate_limited,omitzero"`
}

// Report captures pure measurement evidence for a single evaluated node.
type Report struct {
	GeneralReused         bool                     `json:"general_reused,omitempty"`
	SchemaVersion         int                      `json:"schema_version"`
	MetricVersion         int                      `json:"metric_version"`
	NodeKey               string                   `json:"node_key"`
	EvaluationRevision    string                   `json:"evaluation_revision"`
	WorkerID              string                   `json:"worker_id"`
	Environment           string                   `json:"environment"`
	Core                  engine.Core              `json:"core"`
	CoreVersion           string                   `json:"core_version"`
	Profile               Profile                  `json:"profile"`
	Status                Status                   `json:"status"`
	MeasuredAt            time.Time                `json:"measured_at"`
	CompletedAt           time.Time                `json:"completed_at"`
	FreshUntil            time.Time                `json:"fresh_until,omitzero"`
	GeneralStatus         Status                   `json:"general_status"`
	GeneralFailureCode    string                   `json:"general_failure_code,omitempty"`
	GeneralFailureOrigin  FailureOrigin            `json:"general_failure_origin,omitempty"`
	GeneralMeasuredAt     time.Time                `json:"general_measured_at,omitzero"`
	FailureCode           string                   `json:"failure_code,omitempty"`
	FailureOrigin         FailureOrigin            `json:"failure_origin,omitempty"`
	InfrastructureFailure bool                     `json:"infrastructure_failure,omitempty"`
	Metrics               Metrics                  `json:"metrics,omitzero"`
	Streams               []StreamResult           `json:"streams,omitempty"`
	Services              map[string]ServiceResult `json:"services,omitempty"`
	IP                    []IPResult               `json:"ip,omitempty"`
}

func (r Report) EvidenceAt() time.Time {
	if r.Profile == ProfileGeneral && !r.GeneralMeasuredAt.IsZero() {
		return r.GeneralMeasuredAt
	}
	return r.CompletedAt
}
