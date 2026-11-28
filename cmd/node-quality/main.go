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
  convert       Convert and filter proxy subscriptions (clash-yaml, sing-box-json, uri)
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

func parseServiceChecksFlag(raw string, profile string) (map[string]nq.ServiceCheck, error) {
	raw = strings.TrimSpace(raw)
	builtins := nq.BuiltinUnlockChecks()
	if raw == "" {
		if profile == "services" {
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
		byKind[strings.ToLower(check.Kind)] = append(byKind[strings.ToLower(check.Kind)], name)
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
		BaseContext:       func(net.Listener) context.Context { return ctx },
		Addr:              *address,
		Handler:           nq.ServerHandler(plan, nq.NewBudget(*bandwidth), probe.Options{Token: plan.ProbeToken}),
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
	format := flags.String("format", "clash-yaml", "conversion target (clash-yaml, sing-box-json, uri)")
	filterExpr := flags.String("filter", "", "node filter expression (expr syntax)")
	secMode := flags.String("security", "none", "security policy: none, tls (disable cert bypass), or strict (encrypted + strict TLS)")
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

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	var all []codec.Node
	seen := map[string]bool{}
	if err := codec.LoadSource(ctx, *source, &http.Client{Timeout: time.Minute}, func(batch []codec.Node) error {
		for _, n := range batch {
			if !seen[n.Key] {
				seen[n.Key] = true
				all = append(all, n)
			}
		}
		return nil
	}); err != nil {
		return err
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
	output, err := codec.Encode(selected, codec.Format(*format))
	if err != nil {
		return err
	}
	_, err = os.Stdout.Write(output)
	return err
}

func runEvaluate(args []string) error {
	flags := flag.NewFlagSet("evaluate", flag.ContinueOnError)
	source := flags.String("source", "", "local source file, inline/data URI, or subscription URL (supports |-separated multi-source)")
	core := flags.String("core", "mihomo", "native evaluation core (mihomo or sing-box)")
	probeURL := flags.String("probe-url", "", "HTTPS probe base URL (required for general, ai, availability)")
	profile := flags.String("profile", "general", "evaluation profile: general, ai, availability, or services")
	filterExpr := flags.String("filter", "", "node filter expression (expr syntax)")
	secMode := flags.String("security", "none", "security policy: none, tls (disable cert bypass), or strict (encrypted + strict TLS)")
	servicesFlag := flags.String("services", "", "unlock checks for services profile: 'all' or comma-separated names/kinds")
	serviceCacheTTL := flags.Duration("service-cache-ttl", 0, "optional cache TTL for service evidence reuse (0 = caller-controlled)")
	concurrency := flags.Int("ai-concurrency", 5, "concurrent AI nodes")
	bandwidth := flags.Int64("max-bytes-per-second", 0, "shared download rate budget (0 = unlimited)")
	jsonl := flags.Bool("jsonl", false, "stream one JSON Report per line instead of a single buffered JSON document")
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
	serviceChecks, err := parseServiceChecksFlag(*servicesFlag, *profile)
	if err != nil {
		return err
	}

	plan := nq.DefaultPlan()
	plan.Core = engine.Core(*core)
	plan.ProbeURL = *probeURL
	plan.Profile = *profile
	plan.AI.Concurrency = *concurrency
	plan.ProbeToken = os.Getenv("NODE_QUALITY_TOKEN")
	plan.Filter = *filterExpr
	plan.ServiceChecks = serviceChecks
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

	if requested != "ai" {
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
		stagePlan := plan
		stagePlan.Profile = "general"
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
	return enc.Encode(map[string]any{
		"schema_version": codec.SchemaVersion,
		"reports":        collectedReports,
	})
}
