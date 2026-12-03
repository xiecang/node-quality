package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"sort"
	"strings"
	"syscall"
	"time"

	nq "github.com/xiecang/node-quality/v2"
	"github.com/xiecang/node-quality/v2/codec"
	"github.com/xiecang/node-quality/v2/engine"
	"github.com/xiecang/node-quality/v2/filter"
	"github.com/xiecang/node-quality/v2/probe"
	"github.com/xiecang/node-quality/v2/security"
)

const usageLine = "usage: node-quality probe-server|evaluate|convert|capabilities"

const topHelpText = `usage: node-quality <command> [flags]

Commands:
  probe-server  Run HTTPS/HTTP probe & evaluation API server
  evaluate      Evaluate proxy nodes (general, ai, availability, services)
  convert       Convert and filter proxy subscriptions (clash-yaml, sing-box-json, uri, base64)
  capabilities  Print supported runtime cores, versions, and protocols

Run "node-quality <command> -h" for command-specific flags.
`

func main() {
	if err := run(os.Args); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

type aiCandidate struct {
	report nq.Report
	graph  []codec.Node
}

func chunkAICandidates(candidates []aiCandidate, maxNodes int) (batches [][]codec.Node, targets [][]string, evidence []map[string]nq.Report) {
	var curNodes []codec.Node
	curSeen := map[string]bool{}
	var curTargets []string
	curEvidence := map[string]nq.Report{}

	flush := func() {
		if len(curNodes) == 0 {
			return
		}
		batches = append(batches, curNodes)
		targets = append(targets, curTargets)
		evidence = append(evidence, curEvidence)
		curNodes = nil
		curSeen = map[string]bool{}
		curTargets = nil
		curEvidence = map[string]nq.Report{}
	}

	for _, c := range candidates {
		added := 0
		for _, n := range c.graph {
			if !curSeen[n.Key] {
				added++
			}
		}
		if len(curNodes) > 0 && len(curNodes)+added > maxNodes {
			flush()
		}
		curTargets = append(curTargets, c.report.NodeKey)
		curEvidence[c.report.NodeKey] = c.report
		for _, n := range c.graph {
			if !curSeen[n.Key] {
				curSeen[n.Key] = true
				curNodes = append(curNodes, n)
			}
		}
	}
	flush()
	return batches, targets, evidence
}

func parseSecurityPolicy(mode string) (security.Policy, bool, error) {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "", "none":
		return security.Policy{}, false, nil
	case "tls":
		return security.Policy{RequireEncryption: false, StrictTLS: true}, true, nil
	case "strict":
		return security.DefaultPolicy(), true, nil
	default:
		return security.Policy{}, false, fmt.Errorf("unsupported -security %q (expected none, tls, or strict)", mode)
	}
}

func parseServiceChecksFlag(raw string, profile nq.Profile) (map[string]nq.ServiceCheck, error) {
	raw = strings.TrimSpace(raw)
	builtins := nq.BuiltinUnlockChecks()
	if raw == "" {
		if profile == nq.ProfileServices {
			return builtins, nil
		}
		return nil, nil
	}
	if strings.EqualFold(raw, "all") {
		return builtins, nil
	}
	byLowerName := make(map[string]string, len(builtins))
	byKind := make(map[string][]string, len(builtins))
	for name, check := range builtins {
		byLowerName[strings.ToLower(name)] = name
		byKind[strings.ToLower(string(check.Kind))] = append(byKind[strings.ToLower(string(check.Kind))], name)
	}
	for k := range byKind {
		sort.Strings(byKind[k])
	}
	selected := make(map[string]nq.ServiceCheck)
	for _, token := range strings.Split(raw, ",") {
		token = strings.TrimSpace(token)
		if token == "" {
			continue
		}
		lower := strings.ToLower(token)
		if name, ok := byLowerName[lower]; ok {
			selected[name] = builtins[name]
			continue
		}
		if names, ok := byKind[lower]; ok {
			for _, name := range names {
				selected[name] = builtins[name]
			}
			continue
		}
		return nil, fmt.Errorf("unknown service check %q (use 'all' or built-in names/kinds)", token)
	}
	if len(selected) == 0 {
		return nil, errors.New("empty -services list")
	}
	return selected, nil
}

func parseIPChecksFlag(raw string) (map[string]nq.IPCheck, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" || strings.EqualFold(raw, "none") {
		return nil, nil
	}
	if strings.EqualFold(raw, "builtin") || strings.EqualFold(raw, "all") {
		return nq.BuiltinIPChecks(), nil
	}
	selected := make(map[string]nq.IPCheck)
	for token := range strings.SplitSeq(raw, ",") {
		token = strings.TrimSpace(token)
		if token == "" {
			continue
		}
		kind, ok := nq.ParseIPProviderKind(token)
		if !ok || kind == nq.IPProviderJSON || kind == nq.IPProviderScamalytics {
			return nil, fmt.Errorf("unknown or unsupported -ip-checks provider %q (use 'builtin' or ippure,proxycheck,ip-api,ipinfo,ipapi-is)", token)
		}
		selected[string(kind)] = nq.IPCheck{Kind: kind}
	}
	if len(selected) == 0 {
		return nil, errors.New("empty -ip-checks list")
	}
	if len(selected) > nq.MaxIPChecks {
		return nil, fmt.Errorf("at most %d -ip-checks providers are allowed", nq.MaxIPChecks)
	}
	return selected, nil
}

func run(args []string) error {
	if len(args) < 2 {
		return errors.New(usageLine)
	}
	cmd := args[1]
	switch cmd {
	case "-h", "--help", "help":
		_, _ = fmt.Fprint(os.Stdout, topHelpText)
		return nil
	case "probe-server":
		return runProbeServer(args[2:])
	case "capabilities":
		return runCapabilities(args[2:])
	case "convert":
		return runConvert(args[2:])
	case "evaluate":
		return runEvaluate(args[2:])
	default:
		return fmt.Errorf("unknown command %q (%s)", cmd, usageLine)
	}
}

func runProbeServer(args []string) error {
	flags := flag.NewFlagSet("probe-server", flag.ContinueOnError)
	address := flags.String("listen", "127.0.0.1:8070", "probe listen address")
	core := flags.String("core", "mihomo", "default native evaluation core (mihomo or sing-box)")
	bandwidth := flags.Int64("max-bytes-per-second", 0, "shared download rate budget (0 = unlimited)")
	probeMaxBPS := flags.Int64("probe-max-bytes-per-second", 0, "aggregate /api/v2/probe/download egress rate cap in bytes/sec (0 = unlimited)")
	probeDailyLimit := flags.Int64("probe-daily-bytes-limit", 0, "UTC daily /api/v2/probe/download egress byte cap (0 = unlimited)")
	cert := flags.String("tls-cert", "", "TLS certificate file")
	key := flags.String("tls-key", "", "TLS private key file")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	plan := nq.DefaultPlan()
	plan.Core = engine.Core(*core)
	plan.ProbeToken = os.Getenv("NODE_QUALITY_TOKEN")

	host, _, err := net.SplitHostPort(*address)
	if err != nil {
		return err
	}
	ip := net.ParseIP(host)
	if (ip == nil || !ip.IsLoopback()) && plan.ProbeToken == "" {
		return errors.New("public probe requires NODE_QUALITY_TOKEN")
	}
	if (*cert == "") != (*key == "") {
		return errors.New("tls-cert and tls-key must be configured together")
	}
	server := &http.Server{
		BaseContext: func(net.Listener) context.Context { return ctx },
		Addr:        *address,
		Handler: nq.ServerHandler(plan, nq.NewBudget(*bandwidth), probe.Options{
			Token:             plan.ProbeToken,
			MaxBytesPerSecond: *probeMaxBPS,
			DailyBytesLimit:   *probeDailyLimit,
		}),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = server.Shutdown(shutdown)
	}()
	if *cert != "" && *key != "" {
		err = server.ListenAndServeTLS(*cert, *key)
	} else {
		err = server.ListenAndServe()
	}
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

func runCapabilities(args []string) error {
	flags := flag.NewFlagSet("capabilities", flag.ContinueOnError)
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(engine.Capabilities())
}

func runConvert(args []string) error {
	flags := flag.NewFlagSet("convert", flag.ContinueOnError)
	source := flags.String("source", "", "local source file, inline/data URI, or subscription URL (supports |-separated multi-source)")
	format := flags.String("format", "clash-yaml", "conversion target (clash-yaml, sing-box-json, uri, base64)")
	filterExpr := flags.String("filter", "", "node filter expression (expr syntax)")
	hideExpr := flags.String("hide", "", "hide expression marking matched nodes hidden:true in clash-yaml (expr syntax)")
	secMode := flags.String("security", "none", "security policy: none, tls (disable cert bypass), or strict (encrypted + strict TLS)")
	outPath := flags.String("o", "", "output file path (default stdout)")
	ua := flags.String("ua", "", "custom User-Agent for HTTP subscription fetches")
	proxySpec := flags.String("proxy", "", "HTTP/SOCKS5 proxy URL(s) for fetching subscriptions (supports |-separated per-source proxies)")
	tolerate := flags.Bool("tolerate", false, "skip unsupported entries and partial provider failures, printing diagnostics to stderr")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}

	secPolicy, useSecurity, err := parseSecurityPolicy(*secMode)
	if err != nil {
		return err
	}
	selector, err := filter.Compile(filter.Options{
		Filter: *filterExpr,
	})
	if err != nil {
		return err
	}
	hideSelector, err := filter.Compile(filter.Options{
		Filter: *hideExpr,
	})
	if err != nil {
		return err
	}

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	client := &http.Client{Timeout: time.Minute}
	var all []codec.Node
	seen := map[string]bool{}
	emit := func(batch []codec.Node) error {
		for _, n := range batch {
			if !seen[n.Key] {
				seen[n.Key] = true
				all = append(all, n)
			}
		}
		return nil
	}

	if !*tolerate && strings.TrimSpace(*ua) == "" && strings.TrimSpace(*proxySpec) == "" {
		if err := codec.LoadSource(ctx, *source, client, emit); err != nil {
			return err
		}
	} else {
		requests, reqErr := buildConvertRequests(*source, *ua, *proxySpec)
		if reqErr != nil {
			return reqErr
		}
		summary, loadErr := codec.LoadSourcesDetailed(ctx, requests, client, emit)
		if loadErr != nil {
			return loadErr
		}
		if !*tolerate && (summary.Unsupported > 0 || summary.Partial) {
			msg := "unsupported entry or provider failure"
			if len(summary.Diagnostics) > 0 {
				msg = summary.Diagnostics[0].Message
			}
			return fmt.Errorf("source has %d unsupported entries (partial=%t); first reason: %s", summary.Unsupported, summary.Partial, msg)
		}
		if *tolerate && (summary.Unsupported > 0 || summary.Partial || len(summary.Diagnostics) > 0) {
			fmt.Fprintf(os.Stderr, "convert: loaded %d/%d nodes (%d unsupported, partial=%t)\n",
				summary.Supported, summary.Total, summary.Unsupported, summary.Partial)
			for i, d := range summary.Diagnostics {
				if i >= 10 {
					fmt.Fprintf(os.Stderr, "  ... and %d more diagnostics\n", len(summary.Diagnostics)-10)
					break
				}
				fmt.Fprintf(os.Stderr, "  [%s] %s: %s\n", d.Code, d.Node, d.Message)
			}
		}
	}

	selected, err := selector.Prune(all)
	if err != nil {
		return err
	}
	if useSecurity {
		selected, err = secPolicy.Normalize(selected)
		if err != nil {
			return err
		}
	}
	if hideSelector.Active() {
		hideMask, err := hideSelector.Match(selected)
		if err != nil {
			return err
		}
		for i := range selected {
			if hideMask[i] {
				selected[i].Hidden = true
			}
		}
	}
	output, err := codec.Encode(selected, codec.Format(*format))
	if err != nil {
		return err
	}
	if *outPath != "" {
		return os.WriteFile(*outPath, output, 0o644)
	}
	_, err = os.Stdout.Write(output)
	return err
}

func buildConvertRequests(rawSource, ua, rawProxy string) ([]codec.SourceRequest, error) {
	trimmed := strings.TrimSpace(rawSource)
	if trimmed == "" {
		return nil, errors.New("source is required")
	}
	var sources []string
	if strings.HasPrefix(trimmed, "inline:") || strings.HasPrefix(trimmed, "data:") || !strings.Contains(trimmed, "|") {
		sources = []string{trimmed}
	} else {
		for _, part := range strings.Split(trimmed, "|") {
			part = strings.TrimSpace(part)
			if part != "" {
				sources = append(sources, part)
			}
		}
	}
	if len(sources) == 0 {
		return nil, errors.New("source is required")
	}
	var proxies []string
	if strings.TrimSpace(rawProxy) != "" {
		proxies = strings.Split(rawProxy, "|")
		if len(proxies) > len(sources) {
			return nil, errors.New("proxy count exceeds source count")
		}
	}
	requests := make([]codec.SourceRequest, 0, len(sources))
	for i, src := range sources {
		req := codec.SourceRequest{
			Source:          src,
			AllowLocalFiles: true,
			UserAgent:       strings.TrimSpace(ua),
		}
		if i < len(proxies) {
			p := strings.TrimSpace(proxies[i])
			if p != "" && !strings.Contains(p, "://") {
				p = "http://" + strings.TrimLeft(p, "/")
			}
			req.Proxy = p
		}
		requests = append(requests, req)
	}
	return requests, nil
}

func runEvaluate(args []string) error {
	flags := flag.NewFlagSet("evaluate", flag.ContinueOnError)
	source := flags.String("source", "", "local source file, inline/data URI, or subscription URL (supports |-separated multi-source)")
	core := flags.String("core", "mihomo", "native evaluation core (mihomo or sing-box)")
	probeURL := flags.String("probe-url", "", "HTTPS probe base URL (required for general, ai, availability)")
	downloadURL := flags.String("download-url", "", "optional external HTTPS static file or {bytes} template URL for download speedtests")
	profile := flags.String("profile", "general", "evaluation profile: general, ai, availability, or services")
	filterExpr := flags.String("filter", "", "node filter expression (expr syntax)")
	secMode := flags.String("security", "none", "security policy: none, tls (disable cert bypass), or strict (encrypted + strict TLS)")
	servicesFlag := flags.String("services", "", "unlock checks for services profile: 'all' or comma-separated names/kinds")
	ipChecksFlag := flags.String("ip-checks", "", "exit IP purity checks: 'builtin' or comma-separated providers (ippure,proxycheck,ip-api,ipinfo,ipapi-is)")
	serviceCacheTTL := flags.Duration("service-cache-ttl", 0, "optional cache TTL for service evidence reuse (0 = caller-controlled)")
	concurrency := flags.Int("ai-concurrency", 5, "concurrent AI nodes")
	bandwidth := flags.Int64("max-bytes-per-second", 0, "shared download rate budget (0 = unlimited)")
	jsonl := flags.Bool("jsonl", false, "stream one JSON Report per line instead of a single buffered JSON document")
	table := flags.Bool("table", false, "print an aligned human-readable summary table instead of JSON")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if *table && *jsonl {
		return errors.New("-table and -jsonl cannot be used together")
	}

	secPolicy, useSecurity, err := parseSecurityPolicy(*secMode)
	if err != nil {
		return err
	}
	serviceChecks, err := parseServiceChecksFlag(*servicesFlag, nq.Profile(*profile))
	if err != nil {
		return err
	}
	ipChecks, err := parseIPChecksFlag(*ipChecksFlag)
	if err != nil {
		return err
	}

	plan := nq.DefaultPlan()
	plan.Core = engine.Core(*core)
	plan.ProbeURL = *probeURL
	plan.DownloadURL = *downloadURL
	plan.Profile = nq.Profile(*profile)
	plan.AI.Concurrency = *concurrency
	plan.ProbeToken = os.Getenv("NODE_QUALITY_TOKEN")
	plan.Filter = *filterExpr
	plan.ServiceChecks = serviceChecks
	plan.IPChecks = ipChecks
	plan.ServiceCacheTTL = *serviceCacheTTL

	prepared, err := nq.PreparePlan(plan)
	if err != nil {
		return err
	}
	plan = prepared

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	budget := nq.NewBudget(*bandwidth)
	requested := plan.Profile

	applySecurity := func(nodes []codec.Node) ([]codec.Node, error) {
		if !useSecurity {
			return nodes, nil
		}
		return secPolicy.Normalize(nodes)
	}

	nodeNames := make(map[string]string)
	recordNames := func(nodes []codec.Node) {
		for _, n := range nodes {
			if n.Name != "" {
				if _, exists := nodeNames[n.Key]; !exists {
					nodeNames[n.Key] = n.Name
				}
			}
		}
	}

	if requested != nq.ProfileAI {
		evalCtx, cancelEval := context.WithCancel(ctx)
		defer cancelEval()

		// 1-batch prefetch pipeline: overlap decoding/fetching next batch with evaluating current batch.
		batchCh := make(chan []codec.Node, 1)
		loadErrCh := make(chan error, 1)
		go func() {
			defer close(batchCh)
			loadErrCh <- codec.LoadSource(evalCtx, *source, &http.Client{Timeout: time.Minute}, func(nodes []codec.Node) error {
				select {
				case batchCh <- nodes:
					return nil
				case <-evalCtx.Done():
					return evalCtx.Err()
				}
			})
		}()

		var collectedReports []nq.Report
		enc := json.NewEncoder(os.Stdout)
		var evalErr error
		for nodes := range batchCh {
			if evalErr != nil {
				continue
			}
			filtered, secErr := applySecurity(nodes)
			if secErr != nil {
				evalErr = secErr
				cancelEval()
				continue
			}
			if len(filtered) == 0 {
				continue
			}
			recordNames(filtered)
			reports, err := nq.Evaluate(evalCtx, filtered, plan, budget)
			if err != nil {
				evalErr = err
				cancelEval()
				continue
			}
			if *jsonl {
				for _, r := range reports {
					if err := enc.Encode(r); err != nil {
						evalErr = err
						cancelEval()
						break
					}
				}
			} else {
				collectedReports = append(collectedReports, reports...)
			}
		}
		loadErr := <-loadErrCh
		if evalErr != nil {
			return evalErr
		}
		if loadErr != nil {
			return loadErr
		}
		if *jsonl {
			return nil
		}
		if *table {
			return writeEvaluateTable(os.Stdout, requested, collectedReports, nodeNames)
		}
		if collectedReports == nil {
			collectedReports = []nq.Report{}
		}
		return enc.Encode(map[string]any{
			"schema_version": codec.SchemaVersion,
			"reports":        collectedReports,
		})
	}

	var candidates []aiCandidate
	candidateSeen := map[string]bool{}
	err = codec.LoadSource(ctx, *source, &http.Client{Timeout: time.Minute}, func(nodes []codec.Node) error {
		filtered, secErr := applySecurity(nodes)
		if secErr != nil {
			return secErr
		}
		if len(filtered) == 0 {
			return nil
		}
		recordNames(filtered)
		stagePlan := plan
		stagePlan.Profile = nq.ProfileGeneral
		reports, err := nq.Evaluate(ctx, filtered, stagePlan, budget)
		if err != nil {
			return err
		}
		byKey := make(map[string]codec.Node, len(filtered))
		for _, n := range filtered {
			byKey[n.Key] = n
		}
		for _, r := range reports {
			if r.Status != nq.Pass || candidateSeen[r.NodeKey] {
				continue
			}
			candidateSeen[r.NodeKey] = true
			seen := map[string]bool{}
			var graph []codec.Node
			var visit func(string)
			visit = func(key string) {
				if seen[key] {
					return
				}
				seen[key] = true
				n := byKey[key]
				for _, dep := range n.Dependencies {
					visit(dep)
				}
				graph = append(graph, n)
			}
			visit(r.NodeKey)
			candidates = append(candidates, aiCandidate{report: r, graph: graph})
		}
		sort.Slice(candidates, func(i, j int) bool {
			a, b := candidates[i].report, candidates[j].report
			if a.Metrics.ColdHealthMedian != b.Metrics.ColdHealthMedian {
				return a.Metrics.ColdHealthMedian < b.Metrics.ColdHealthMedian
			}
			return a.NodeKey < b.NodeKey
		})
		if len(candidates) > plan.AI.CandidateLimit {
			for _, dropped := range candidates[plan.AI.CandidateLimit:] {
				delete(candidateSeen, dropped.report.NodeKey)
			}
			candidates = candidates[:plan.AI.CandidateLimit]
		}
		return nil
	})
	if err != nil {
		return err
	}

	batches, targets, evidence := chunkAICandidates(candidates, 200)
	enc := json.NewEncoder(os.Stdout)
	collectedReports := make([]nq.Report, 0, len(candidates))
	for i := range batches {
		aiPlan := plan
		aiPlan.TargetKeys = targets[i]
		aiPlan.GeneralEvidence = evidence[i]
		part, err := nq.Evaluate(ctx, batches[i], aiPlan, budget)
		if err != nil {
			return err
		}
		if *jsonl {
			for _, r := range part {
				if err := enc.Encode(r); err != nil {
					return err
				}
			}
		} else {
			collectedReports = append(collectedReports, part...)
		}
	}
	if *jsonl {
		return nil
	}
	if *table {
		return writeEvaluateTable(os.Stdout, requested, collectedReports, nodeNames)
	}
	return enc.Encode(map[string]any{
		"schema_version": codec.SchemaVersion,
		"reports":        collectedReports,
	})
}
