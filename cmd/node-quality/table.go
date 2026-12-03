package main

import (
	"cmp"
	"fmt"
	"io"
	"math"
	"slices"
	"strings"
	"text/tabwriter"
	"time"

	nq "github.com/xiecang/node-quality/v2"
)

func writeEvaluateTable(w io.Writer, profile nq.Profile, reports []nq.Report, nodeNames map[string]string) error {
	ordered := slices.Clone(reports)
	slices.SortFunc(ordered, func(a, b nq.Report) int {
		if c := cmp.Compare(statusSortRank(a.Status), statusSortRank(b.Status)); c != 0 {
			return c
		}
		switch profile {
		case nq.ProfileServices:
			if c := cmp.Compare(countPassedServices(b.Services), countPassedServices(a.Services)); c != 0 {
				return c
			}
		case nq.ProfileGeneral, nq.ProfileAI:
			if c := cmp.Compare(b.Metrics.GoodputBytesPerSecond, a.Metrics.GoodputBytesPerSecond); c != 0 {
				return c
			}
			if c := cmp.Compare(reportLatency(a.Metrics), reportLatency(b.Metrics)); c != 0 {
				return c
			}
		default:
			if c := cmp.Compare(reportLatency(a.Metrics), reportLatency(b.Metrics)); c != 0 {
				return c
			}
		}
		return cmp.Compare(displayNodeName(a.NodeKey, nodeNames), displayNodeName(b.NodeKey, nodeNames))
	})

	hasIP := slices.ContainsFunc(ordered, func(r nq.Report) bool {
		return slices.ContainsFunc(r.IP, isConfiguredIPResult)
	})
	tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)

	switch profile {
	case nq.ProfileServices:
		if hasIP {
			_, _ = fmt.Fprintln(tw, "NODE\tCORE\tSTATUS\tUNLOCKED\tBLOCKED\tEXIT IP")
		} else {
			_, _ = fmt.Fprintln(tw, "NODE\tCORE\tSTATUS\tUNLOCKED\tBLOCKED")
		}
		for _, r := range ordered {
			unlocked, blocked := formatServicesSummary(r.Services)
			if hasIP {
				_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n",
					displayNodeName(r.NodeKey, nodeNames),
					r.Core,
					formatStatusCell(r),
					unlocked,
					blocked,
					formatIPSummary(r.IP),
				)
			} else {
				_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n",
					displayNodeName(r.NodeKey, nodeNames),
					r.Core,
					formatStatusCell(r),
					unlocked,
					blocked,
				)
			}
		}
	case nq.ProfileAI:
		if hasIP {
			_, _ = fmt.Fprintln(tw, "NODE\tCORE\tSTATUS\tLATENCY\tGOODPUT\tAI STREAMS\tEXIT IP")
		} else {
			_, _ = fmt.Fprintln(tw, "NODE\tCORE\tSTATUS\tLATENCY\tGOODPUT\tAI STREAMS")
		}
		for _, r := range ordered {
			if hasIP {
				_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
					displayNodeName(r.NodeKey, nodeNames),
					r.Core,
					formatStatusCell(r),
					formatLatencyCell(r.Metrics),
					formatGoodputCell(r.Metrics),
					formatStreamsCell(r.Streams),
					formatIPSummary(r.IP),
				)
			} else {
				_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n",
					displayNodeName(r.NodeKey, nodeNames),
					r.Core,
					formatStatusCell(r),
					formatLatencyCell(r.Metrics),
					formatGoodputCell(r.Metrics),
					formatStreamsCell(r.Streams),
				)
			}
		}
	case nq.ProfileGeneral:
		if hasIP {
			_, _ = fmt.Fprintln(tw, "NODE\tCORE\tSTATUS\tLATENCY\tGOODPUT\tEXIT IP")
		} else {
			_, _ = fmt.Fprintln(tw, "NODE\tCORE\tSTATUS\tLATENCY\tGOODPUT")
		}
		for _, r := range ordered {
			if hasIP {
				_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n",
					displayNodeName(r.NodeKey, nodeNames),
					r.Core,
					formatStatusCell(r),
					formatLatencyCell(r.Metrics),
					formatGoodputCell(r.Metrics),
					formatIPSummary(r.IP),
				)
			} else {
				_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n",
					displayNodeName(r.NodeKey, nodeNames),
					r.Core,
					formatStatusCell(r),
					formatLatencyCell(r.Metrics),
					formatGoodputCell(r.Metrics),
				)
			}
		}
	default:
		_, _ = fmt.Fprintln(tw, "NODE\tCORE\tSTATUS\tLATENCY\tDETAIL")
		for _, r := range ordered {
			detail := "-"
			if r.FailureCode != "" {
				if r.FailureOrigin != "" {
					detail = fmt.Sprintf("%s/%s", r.FailureOrigin, r.FailureCode)
				} else {
					detail = r.FailureCode
				}
			}
			_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n",
				displayNodeName(r.NodeKey, nodeNames),
				r.Core,
				string(r.Status),
				formatLatencyCell(r.Metrics),
				detail,
			)
		}
	}

	if err := tw.Flush(); err != nil {
		return err
	}

	var passCount, failCount, unknownCount int
	var coreLabel string
	for _, r := range ordered {
		if coreLabel == "" {
			coreLabel = string(r.Core)
		} else if coreLabel != string(r.Core) {
			coreLabel = "mixed"
		}
		switch r.Status {
		case nq.Pass:
			passCount++
		case nq.Fail:
			failCount++
		default:
			unknownCount++
		}
	}
	parts := []string{fmt.Sprintf("%d pass", passCount)}
	if failCount > 0 {
		parts = append(parts, fmt.Sprintf("%d fail", failCount))
	}
	if unknownCount > 0 {
		parts = append(parts, fmt.Sprintf("%d unknown", unknownCount))
	}
	_, err := fmt.Fprintf(w, "\nsummary: %d nodes (%s) · profile=%s · core=%s\n",
		len(ordered),
		strings.Join(parts, ", "),
		profile,
		cmp.Or(coreLabel, "-"),
	)
	return err
}

func statusSortRank(s nq.Status) int {
	switch s {
	case nq.Pass:
		return 0
	case nq.Unknown:
		return 1
	default:
		return 2
	}
}

func reportLatency(m nq.Metrics) time.Duration {
	if m.ColdHealthSamples > 0 {
		return m.ColdHealthMedian
	}
	if m.ReusedHealthSamples > 0 {
		return m.ReusedHealthMedian
	}
	return time.Duration(math.MaxInt64)
}

func countPassedServices(services map[string]nq.ServiceResult) int {
	n := 0
	for _, res := range services {
		if res.Status == nq.Pass {
			n++
		}
	}
	return n
}

func isConfiguredIPResult(ip nq.IPResult) bool {
	return ip.FailureCode != nq.IPFailureUnconfigured && ip.Provider != "unconfigured"
}

func displayNodeName(key string, names map[string]string) string {
	name := strings.Join(strings.Fields(names[key]), " ")
	if name == "" {
		runes := []rune(strings.Join(strings.Fields(key), " "))
		if len(runes) > 10 {
			return string(runes[:10])
		}
		return cmp.Or(string(runes), "-")
	}
	runes := []rune(name)
	if len(runes) > 28 {
		return string(runes[:27]) + "…"
	}
	return name
}

func formatStatusCell(r nq.Report) string {
	if r.Status == nq.Pass || r.FailureCode == "" {
		return string(r.Status)
	}
	return fmt.Sprintf("%s (%s)", r.Status, r.FailureCode)
}

func formatLatencyCell(m nq.Metrics) string {
	coldOK := m.ColdHealthSamples > 0 && m.ColdHealthMedian > 0
	reusedOK := m.ReusedHealthSamples > 0 && m.ReusedHealthMedian > 0
	switch {
	case coldOK && reusedOK:
		return fmt.Sprintf("%dms / %dms", m.ColdHealthMedian.Milliseconds(), m.ReusedHealthMedian.Milliseconds())
	case coldOK:
		return fmt.Sprintf("%dms", m.ColdHealthMedian.Milliseconds())
	case reusedOK:
		return fmt.Sprintf("%dms", m.ReusedHealthMedian.Milliseconds())
	default:
		return "-"
	}
}

func formatGoodputCell(m nq.Metrics) string {
	bps := m.GoodputBytesPerSecond
	if math.IsNaN(bps) || math.IsInf(bps, 0) || bps <= 0 {
		return "-"
	}
	mib := bps / (1 << 20)
	if mib >= 1 {
		return fmt.Sprintf("%.2f MiB/s", mib)
	}
	return fmt.Sprintf("%.0f KiB/s", bps/1024)
}

func formatStreamsCell(streams []nq.StreamResult) string {
	if len(streams) == 0 {
		return "-"
	}
	parts := make([]string, 0, len(streams))
	for _, s := range streams {
		proto := string(s.Protocol)
		if proto == string(nq.StreamProtocolWebSocket) {
			proto = "ws"
		}
		if s.Status == nq.Pass {
			parts = append(parts, proto+":ok")
			continue
		}
		detail := string(s.Status)
		switch {
		case s.FailureStage != "" && s.FailureReason != "":
			detail = fmt.Sprintf("%s/%s", s.FailureStage, s.FailureReason)
		case s.FailureReason != "":
			detail = string(s.FailureReason)
		case s.FailureStage != "":
			detail = string(s.FailureStage)
		}
		parts = append(parts, proto+":"+detail)
	}
	return strings.Join(parts, " ")
}

func formatServicesSummary(services map[string]nq.ServiceResult) (unlocked, blocked string) {
	if len(services) == 0 {
		return "-", "-"
	}
	names := make([]string, 0, len(services))
	for name := range services {
		names = append(names, name)
	}
	slices.Sort(names)

	var passList, failList []string
	var unknownCount int
	for _, name := range names {
		res := services[name]
		switch res.Status {
		case nq.Pass:
			label := name
			switch {
			case res.Region != "" && res.Detail != "":
				label = fmt.Sprintf("%s(%s/%s)", name, res.Region, res.Detail)
			case res.Region != "":
				label = fmt.Sprintf("%s(%s)", name, res.Region)
			case res.Detail != "":
				label = fmt.Sprintf("%s(%s)", name, res.Detail)
			}
			passList = append(passList, label)
		case nq.Fail:
			if res.Region != "" {
				failList = append(failList, fmt.Sprintf("%s(%s)", name, res.Region))
			} else {
				failList = append(failList, name)
			}
		default:
			unknownCount++
		}
	}
	if unknownCount > 0 {
		failList = append(failList, fmt.Sprintf("err:%d", unknownCount))
	}
	unlocked = "-"
	if len(passList) > 0 {
		unlocked = strings.Join(passList, " ")
	}
	blocked = "-"
	if len(failList) > 0 {
		blocked = strings.Join(failList, " ")
	}
	return unlocked, blocked
}

func formatIPSummary(results []nq.IPResult) string {
	if len(results) == 0 {
		return "-"
	}
	var clock time.Time
	hasClock := slices.ContainsFunc(results, func(ip nq.IPResult) bool {
		return ip.Status == nq.Pass && !ip.ExpiresAt.IsZero()
	})
	if hasClock {
		clock = time.Now()
	}
	summary := nq.SummarizeIP(results, clock)
	if summary.ValidProviders == 0 {
		return "-"
	}
	var country string
	for _, ip := range results {
		if ip.Status != nq.Pass || ip.Conflict {
			continue
		}
		if !clock.IsZero() && (ip.ExpiresAt.IsZero() || !clock.Before(ip.ExpiresAt)) {
			continue
		}
		if ip.Country != "" {
			country = strings.ToUpper(strings.TrimSpace(ip.Country))
			break
		}
	}

	var b strings.Builder
	if country != "" {
		b.WriteString(country)
	}
	if summary.NetworkType != "" && summary.NetworkType != nq.IPNetworkUnknown {
		if b.Len() > 0 {
			b.WriteByte(' ')
		}
		b.WriteString(string(summary.NetworkType))
	}
	if summary.Native != nil {
		if *summary.Native {
			b.WriteString("(native)")
		} else {
			b.WriteString("(broadcast)")
		}
	}
	if summary.RiskScore != nil {
		if b.Len() > 0 {
			b.WriteString(" · ")
		}
		fmt.Fprintf(&b, "%.0f/100", math.Round(summary.Preference))
	}
	if b.Len() == 0 {
		return "-"
	}
	return b.String()
}
