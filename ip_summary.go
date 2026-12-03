package nodequality

import (
	"math"
	"time"
)

// IPQualityTier classifies normalized egress IP purity (0..100, higher is cleaner)
// into a bounded enum shared by CLI tables, ranking diagnostics, and telemetry.
type IPQualityTier string

const (
	IPTierPristine IPQualityTier = "pristine"
	IPTierClean    IPQualityTier = "clean"
	IPTierNeutral  IPQualityTier = "neutral"
	IPTierElevated IPQualityTier = "elevated"
	IPTierHighRisk IPQualityTier = "high_risk"
)

// IPSummary aggregates multi-provider egress IP observations into one
// consistent quality assessment.
type IPSummary struct {
	Preference     float64       `json:"preference"`
	Tier           IPQualityTier `json:"tier"`
	NetworkType    IPNetworkType `json:"network_type,omitempty"`
	Native         *bool         `json:"native,omitempty"`
	RiskScore      *float64      `json:"risk_score,omitempty"`
	ValidProviders int           `json:"valid_providers"`
	TotalProviders int           `json:"total_providers"`
}

const (
	ipPriorWeight           = 0.20
	ipPriorNeutral          = 50.0
	ipSevereMinConfidence   = 0.70
	ipSevereMaxReputation   = 25.0
	ipSevereMeanBlendWeight = 0.65
	ipBroadcastPenalty      = 6.0
)

// IPQualityTierFor maps a 0..100 IP preference score into its bounded IPQualityTier.
func IPQualityTierFor(preference float64) IPQualityTier {
	switch {
	case preference >= 80:
		return IPTierPristine
	case preference >= 60:
		return IPTierClean
	case preference >= 40:
		return IPTierNeutral
	case preference >= 25:
		return IPTierElevated
	default:
		return IPTierHighRisk
	}
}

func ipNetworkMaxPreference(t IPNetworkType) (float64, bool) {
	switch t {
	case IPNetworkTor:
		return 15.0, true
	case IPNetworkAbuser:
		return 22.0, true
	case IPNetworkProxy, IPNetworkVPN:
		return 38.0, true
	case IPNetworkHosting:
		return 75.0, true
	case IPNetworkBusiness:
		return 78.0, true
	default:
		return 0, false
	}
}

func ipNetworkSeverity(t IPNetworkType) int {
	switch t {
	case IPNetworkTor:
		return 9
	case IPNetworkAbuser:
		return 8
	case IPNetworkProxy:
		return 7
	case IPNetworkVPN:
		return 6
	case IPNetworkHosting:
		return 5
	case IPNetworkBusiness:
		return 4
	case IPNetworkISP:
		return 3
	case IPNetworkResidential:
		return 2
	case IPNetworkMobile:
		return 1
	default:
		return 0
	}
}

func validIPConfidence(conf float64) bool {
	return !math.IsNaN(conf) && !math.IsInf(conf, 0) && conf > 0 && conf <= 1
}

// SummarizeIP aggregates multi-provider egress IP observations using Bayesian
// confidence-weighted shrinkage toward neutral (50), a conservative floor when
// a high-confidence source flags severe abuse/Tor risk, structural network-type
// ceilings, and a broadcast-IP discount.
// When now is non-zero, expired or future-dated entries are excluded.
func SummarizeIP(results []IPResult, now time.Time) IPSummary {
	summary := IPSummary{
		Preference:     ipPriorNeutral,
		Tier:           IPTierNeutral,
		TotalProviders: len(results),
	}
	weightSum, weightedRep := 0.0, 0.0
	hasSevere, minSevere := false, 100.0
	bestTypeConf := -1.0
	bestTypeSev := 0
	nativeVotes, broadcastVotes := 0, 0

	for _, ip := range results {
		if ip.Status != Pass || ip.Conflict {
			continue
		}
		if !now.IsZero() {
			if (!ip.ExpiresAt.IsZero() && !now.Before(ip.ExpiresAt)) || (!ip.MeasuredAt.IsZero() && ip.MeasuredAt.After(now)) {
				continue
			}
			// Require explicit expiry when filtering against a clock, matching cache semantics.
			if ip.ExpiresAt.IsZero() {
				continue
			}
		}
		summary.ValidProviders++
		if ip.Native != nil {
			if *ip.Native {
				nativeVotes++
			} else {
				broadcastVotes++
			}
		}
		if ip.NetworkType != IPNetworkUnknown && ip.NetworkType.Valid() {
			sev := ipNetworkSeverity(ip.NetworkType)
			conf := 0.0
			if validIPConfidence(ip.Confidence) {
				conf = ip.Confidence
			}
			// High-confidence threat classifications take precedence over benign labels;
			// otherwise prefer the highest-confidence classification.
			highThreat := conf >= ipSevereMinConfidence && sev >= ipNetworkSeverity(IPNetworkVPN)
			prevHighThreat := bestTypeConf >= ipSevereMinConfidence && bestTypeSev >= ipNetworkSeverity(IPNetworkVPN)
			switch {
			case highThreat && (!prevHighThreat || sev > bestTypeSev || (sev == bestTypeSev && conf > bestTypeConf)):
				summary.NetworkType, bestTypeConf, bestTypeSev = ip.NetworkType, conf, sev
			case !prevHighThreat && (conf > bestTypeConf || (conf == bestTypeConf && sev > bestTypeSev)):
				summary.NetworkType, bestTypeConf, bestTypeSev = ip.NetworkType, conf, sev
			}
		}
		if ip.Reputation == nil || math.IsNaN(*ip.Reputation) || math.IsInf(*ip.Reputation, 0) || *ip.Reputation < 0 || *ip.Reputation > 100 || !validIPConfidence(ip.Confidence) {
			continue
		}
		weightSum += ip.Confidence
		weightedRep += ip.Confidence * (*ip.Reputation)
		if ip.Confidence >= ipSevereMinConfidence && *ip.Reputation <= ipSevereMaxReputation {
			if !hasSevere || *ip.Reputation < minSevere {
				hasSevere = true
				minSevere = *ip.Reputation
			}
		}
	}
	if nativeVotes > 0 || broadcastVotes > 0 {
		summary.Native = new(nativeVotes > broadcastVotes)
	}
	if weightSum > 0 {
		mean := (ipPriorWeight*ipPriorNeutral + weightedRep) / (ipPriorWeight + weightSum)
		pref := mean
		if hasSevere && minSevere < mean {
			pref = ipSevereMeanBlendWeight*mean + (1-ipSevereMeanBlendWeight)*minSevere
		}
		if capVal, capped := ipNetworkMaxPreference(summary.NetworkType); capped {
			pref = min(pref, capVal)
		}
		if summary.Native != nil && !*summary.Native {
			pref -= ipBroadcastPenalty
		}
		pref = math.Round(pref*100) / 100
		pref = max(0, min(100, pref))
		summary.Preference = pref
		summary.Tier = IPQualityTierFor(pref)
		summary.RiskScore = new(math.Round((100-pref)*100) / 100)
	}
	return summary
}
