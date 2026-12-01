package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"regexp"
	"strings"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/include"
	sblog "github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-tun"
	sj "github.com/sagernet/sing/common/json"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/service"
	"github.com/xiecang/node-quality/v2/codec"
)

var errDisabledCapability = errors.New("outbound capability is disabled in a measurement runtime")

var singBoxAllowedTypes = map[string]bool{
	"direct":      true,
	"http":        true,
	"socks":       true,
	"shadowsocks": true,
	"vmess":       true,
	"vless":       true,
	"trojan":      true,
	"hysteria":    true,
	"hysteria2":   true,
	"tuic":        true,
	"anytls":      true,
	"wireguard":   true,
	"shadowtls":   true,
	"snell":       true,
	"ssh":         true,
	"naive":       hasNaiveOutbound,
	"ss":          true,
	"socks5":      true,
}

var sensitiveKeyPattern = regexp.MustCompile(`(?i)("?(?:private[_-]key|preshared[_-]key)"?\s*[=:]\s*)("[^"]*"|'[^']*'|[^\s,;)}\]]+)`)
var nodeKeyHexPattern = regexp.MustCompile(`\b[0-9a-f]{64}\b`)

func sanitizeEngineError(err error) error {
	if err == nil {
		return nil
	}
	original := err.Error()
	sanitized := sanitizeEngineErrorText(original)
	if sanitized == original {
		return err
	}
	return errors.New(sanitized)
}

func sanitizeEngineErrorText(text string) string {
	sanitized := sensitiveKeyPattern.ReplaceAllString(text, "${1}[REDACTED]")
	lower := strings.ToLower(sanitized)
	const marker = "setup wireguard:"
	if idx := strings.Index(lower, marker); idx != -1 {
		rest := sanitized[idx+len(marker):]
		if strings.Contains(rest, "\n") {
			lastNL := strings.LastIndex(rest, "\n")
			tail := strings.TrimSpace(rest[lastNL+1:])
			if strings.HasPrefix(tail, ":") && !strings.Contains(tail, "=") {
				sanitized = sanitized[:idx] + "setup wireguard: [REDACTED]" + tail
			} else {
				sanitized = sanitized[:idx] + "setup wireguard: [REDACTED]"
			}
		}
	}
	return sanitized
}

func validateWireGuardEndpoints(endpoints []option.Endpoint) error {
	for _, endpoint := range endpoints {
		if wg, ok := endpoint.Options.(*option.WireGuardEndpointOptions); ok && tun.WithGVisor {
			seen := map[netip.Addr]bool{netip.AddrFrom4([4]byte{255, 255, 255, 255}): true}
			for _, prefix := range wg.Address {
				if !prefix.IsValid() {
					return errors.New("invalid WireGuard local address")
				}
				if seen[prefix.Addr()] {
					return errors.New("duplicate WireGuard local address")
				}
				seen[prefix.Addr()] = true
			}
		}
	}
	return nil
}

func closeSingBox(instance *box.Box, unstartedEndpoints []adapter.Endpoint) error {
	var err error
	if instance != nil {
		if e := instance.Close(); e != nil && !errors.Is(e, os.ErrClosed) && !errors.Is(e, net.ErrClosed) {
			err = errors.Join(err, e)
		}
	}
	if len(unstartedEndpoints) > 0 {
		scope := adapter.NewScope(context.Background(), sblog.NewNOPFactory().Logger())
		for _, endpoint := range unstartedEndpoints {
			if closer, ok := endpoint.(interface{ Close() error }); ok {
				if e := closer.Close(); e != nil && !errors.Is(e, os.ErrClosed) && !errors.Is(e, net.ErrClosed) {
					err = errors.Join(err, e)
				}
				continue
			}
			// sing-box 1.14.6 registers WireGuard endpoint cleanup during StartStateInitialize;
			// unstarted instances (e.g. CheckSingBox or failed box.New) must bind and close that scope
			// to avoid leaking gVisor TCP processors.
			if endpoint.Type() == "wireguard" {
				_ = endpoint.Start(adapter.StartStateInitialize, scope)
			}
		}
		if e := scope.Close(); e != nil && !errors.Is(e, os.ErrClosed) && !errors.Is(e, net.ErrClosed) {
			err = errors.Join(err, e)
		}
	}
	return err
}

func startSingBoxMaps(ctx context.Context, outbounds, rawEndpoints []map[string]any) (*box.Box, []adapter.Endpoint, context.CancelFunc, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, nil, err
	}
	doc := map[string]any{
		"outbounds": outbounds,
		"log":       map[string]any{"disabled": true},
		"dns":       map[string]any{"servers": []any{map[string]any{"type": "local", "tag": "local"}}},
		"route":     map[string]any{"default_domain_resolver": "local"},
	}
	if len(rawEndpoints) > 0 {
		doc["endpoints"] = rawEndpoints
	}
	content, err := json.Marshal(doc)
	if err != nil {
		return nil, nil, nil, sanitizeEngineError(err)
	}
	boxBaseCtx, cancelBox := context.WithCancel(ctx)
	boxCtx := include.Context(service.ExtendContext(boxBaseCtx))
	var options option.Options
	if err = sj.UnmarshalContext(boxCtx, content, &options); err != nil {
		cancelBox()
		return nil, nil, nil, sanitizeEngineError(fmt.Errorf("parse native sing-box config: %w", err))
	}
	if err = validateWireGuardEndpoints(options.Endpoints); err != nil {
		cancelBox()
		return nil, nil, nil, sanitizeEngineError(err)
	}
	service.MustRegister[adapter.EndpointManager](boxCtx, nil)
	instance, err := box.New(box.Options{Context: boxCtx, Options: options})
	var endpoints []adapter.Endpoint
	if manager := service.FromContext[adapter.EndpointManager](boxCtx); manager != nil {
		endpoints = manager.Endpoints()
	}
	if err != nil {
		_ = closeSingBox(instance, endpoints)
		cancelBox()
		return nil, nil, nil, sanitizeEngineError(fmt.Errorf("construct native sing-box: %w", err))
	}
	if err = instance.Start(); err != nil {
		_ = closeSingBox(instance, endpoints)
		cancelBox()
		return nil, nil, nil, sanitizeEngineError(fmt.Errorf("start native sing-box: %w", err))
	}
	// Once started, instance.Close() owns every endpoint cleanup via sing-box's lifecycle scope;
	// cancelBox unlinks any child cancelCtx from a long-lived caller ctx upon Batch.Close().
	return instance, nil, cancelBox, nil
}

type singBoxEncodedCache struct {
	outboundsByTag map[string]map[string]any
	endpointsByTag map[string]map[string]any
	knownKeys      map[string]bool
}

func (c *singBoxEncodedCache) slice(nodes []codec.Node) ([]map[string]any, []map[string]any) {
	outbounds := make([]map[string]any, 0, len(nodes))
	var endpoints []map[string]any
	addedOut := make(map[string]bool, len(nodes))
	for _, n := range nodes {
		if ep, ok := c.endpointsByTag[n.Key]; ok {
			endpoints = append(endpoints, ep)
			continue
		}
		if cfg, ok := c.outboundsByTag[n.Key]; ok && !addedOut[n.Key] {
			// Include internal helper outbound (e.g. ShadowTLS transport) if referenced by detour.
			if detour, _ := cfg["detour"].(string); detour != "" && !c.knownKeys[detour] {
				if helper, ok := c.outboundsByTag[detour]; ok && !addedOut[detour] {
					addedOut[detour] = true
					outbounds = append(outbounds, helper)
				}
			}
			addedOut[n.Key] = true
			outbounds = append(outbounds, cfg)
		}
	}
	return outbounds, endpoints
}

func (b *Batch) openSingBox(ctx context.Context, nodes []codec.Node) error {
	if len(nodes) == 0 {
		return nil
	}
	byKey := make(map[string]codec.Node, len(nodes))
	for _, n := range nodes {
		byKey[n.Key] = n
	}
	unsafeMemo := make(map[string]bool, len(nodes))
	var isUnsafe func(string) bool
	isUnsafe = func(key string) bool {
		if v, ok := unsafeMemo[key]; ok {
			return v
		}
		n, ok := byKey[key]
		if !ok {
			unsafeMemo[key] = true
			return true
		}
		kind, _ := n.Config["type"].(string)
		if !singBoxAllowedTypes[kind] || (kind == "wireguard" && n.Config["system"] == true) {
			unsafeMemo[key] = true
			return true
		}
		if kind == "ssh" {
			for _, pkKey := range []string{"private-key", "private_key"} {
				if raw, exists := n.Config[pkKey]; exists && raw != nil {
					if s, ok := raw.(string); !ok || (s != "" && !strings.Contains(s, "PRIVATE KEY")) {
						unsafeMemo[key] = true
						return true
					}
				}
			}
			if hasNonEmptyConfigValue(n.Config, "private_key_path") {
				unsafeMemo[key] = true
				return true
			}
		}
		for _, dep := range n.Dependencies {
			if isUnsafe(dep) {
				unsafeMemo[key] = true
				return true
			}
		}
		unsafeMemo[key] = false
		return false
	}

	usable := make([]codec.Node, 0, len(nodes))
	seenUsable := make(map[string]bool, len(nodes))
	for _, n := range nodes {
		if isUnsafe(n.Key) {
			b.failures[n.Key] = errDisabledCapability
			continue
		}
		if !seenUsable[n.Key] {
			seenUsable[n.Key] = true
			usable = append(usable, n)
		}
	}
	if len(usable) == 0 {
		return nil
	}

	closureNodes := func(subset []codec.Node, pool []codec.Node) []codec.Node {
		needed := make(map[string]bool, len(subset))
		var mark func(string)
		mark = func(key string) {
			if needed[key] {
				return
			}
			needed[key] = true
			for _, dep := range byKey[key].Dependencies {
				mark(dep)
			}
		}
		for _, n := range subset {
			mark(n.Key)
		}
		out := make([]codec.Node, 0, len(needed))
		for _, n := range pool {
			if needed[n.Key] {
				out = append(out, n)
			}
		}
		return out
	}

	// Convert all usable nodes to sing-box maps once per batch, caching them for reuse
	// across initial start, failure isolation, and final healthy startup.
	cache := &singBoxEncodedCache{
		outboundsByTag: make(map[string]map[string]any, len(usable)),
		endpointsByTag: make(map[string]map[string]any),
		knownKeys:      seenUsable,
	}
	indexEncoded := func(outs, eps []map[string]any) {
		for _, o := range outs {
			if tag, _ := o["tag"].(string); tag != "" {
				cache.outboundsByTag[tag] = o
			}
		}
		for _, e := range eps {
			if tag, _ := e["tag"].(string); tag != "" {
				cache.endpointsByTag[tag] = e
			}
		}
	}
	allOut, allEp, convErr := codec.EncodeSingBoxNodes(usable, codec.RuntimeNames(usable))
	if convErr == nil {
		indexEncoded(allOut, allEp)
	} else {
		// Isolate conversion-only failures per node before touching sing-box runtime.
		converted := make([]codec.Node, 0, len(usable))
		for _, n := range usable {
			cl := closureNodes([]codec.Node{n}, usable)
			outs, eps, e := codec.EncodeSingBoxNodes(cl, codec.RuntimeNames(cl))
			if e != nil {
				b.failures[n.Key] = sanitizeEngineError(e)
				continue
			}
			indexEncoded(outs, eps)
			converted = append(converted, n)
		}
		usable = converted
		if len(usable) == 0 {
			return nil
		}
	}

	startCached := func(subset []codec.Node) (*box.Box, []adapter.Endpoint, context.CancelFunc, error) {
		outs, eps := cache.slice(subset)
		return startSingBoxMaps(ctx, outs, eps)
	}
	closeAttempt := func(inst *box.Box, eps []adapter.Endpoint, cancel context.CancelFunc) {
		_ = closeSingBox(inst, eps)
		if cancel != nil {
			cancel()
		}
	}

	var closureErr func(string) error
	closureErr = func(key string) error {
		if e := b.failures[key]; e != nil {
			return e
		}
		for _, dep := range byKey[key].Dependencies {
			if e := closureErr(dep); e != nil {
				b.failures[key] = e
				return e
			}
		}
		return nil
	}

	filterHealthy := func(pool []codec.Node) []codec.Node {
		healthy := make([]codec.Node, 0, len(pool))
		for _, n := range pool {
			if closureErr(n.Key) == nil {
				healthy = append(healthy, n)
			}
		}
		return healthy
	}

	instance, endpoints, cancelBox, err := startCached(usable)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if len(usable) == 1 {
			b.failures[usable[0].Key] = err
			return nil
		}

		// Fast path: sing-box errors usually cite the failing outbound/endpoint tag (64-hex node key).
		// Verify mentioned keys directly before falling back to binary search.
		isolatedDirect := false
		for _, candidate := range nodeKeyHexPattern.FindAllString(err.Error(), 4) {
			if !seenUsable[candidate] || b.failures[candidate] != nil {
				continue
			}
			cl := closureNodes([]codec.Node{byKey[candidate]}, usable)
			inst, eps, cfn, subErr := startCached(cl)
			closeAttempt(inst, eps, cfn)
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if subErr != nil {
				b.failures[candidate] = subErr
				isolatedDirect = true
			}
		}
		if isolatedDirect {
			remaining := filterHealthy(usable)
			if len(remaining) == 0 {
				return nil
			}
			instance, endpoints, cancelBox, err = startCached(remaining)
			if err == nil {
				usable = remaining
			} else if ctx.Err() != nil {
				return ctx.Err()
			} else {
				usable = remaining
			}
		}

		if err != nil {
			var isolate func(candidates []codec.Node, rootFailed bool)
			isolate = func(candidates []codec.Node, rootFailed bool) {
				if len(candidates) == 0 || ctx.Err() != nil {
					return
				}
				if !rootFailed {
					cl := closureNodes(candidates, usable)
					inst, eps, cfn, subErr := startCached(cl)
					closeAttempt(inst, eps, cfn)
					if subErr == nil || ctx.Err() != nil {
						return
					}
					if len(candidates) == 1 {
						b.failures[candidates[0].Key] = subErr
						return
					}
				} else if len(candidates) == 1 {
					cl := closureNodes(candidates, usable)
					inst, eps, cfn, subErr := startCached(cl)
					closeAttempt(inst, eps, cfn)
					if subErr != nil && ctx.Err() == nil {
						b.failures[candidates[0].Key] = subErr
					}
					return
				}
				mid := len(candidates) / 2
				isolate(candidates[:mid], false)
				isolate(candidates[mid:], false)
			}
			isolate(usable, true)
			if ctx.Err() != nil {
				return ctx.Err()
			}

			healthy := filterHealthy(usable)
			if len(healthy) == 0 {
				return nil
			}
			instance, endpoints, cancelBox, err = startCached(healthy)
			if err != nil {
				return err
			}
			usable = healthy
		}
	}

	b.box = instance
	b.endpoints = endpoints
	b.boxCancel = cancelBox
	for _, n := range usable {
		outbound, ok := b.box.Outbound().Outbound(n.Key)
		if !ok {
			return fmt.Errorf("missing native sing-box outbound %s", n.Key)
		}
		b.dialers[n.Key] = func(ctx context.Context, network, address string) (net.Conn, error) {
			return outbound.DialContext(ctx, network, M.ParseSocksaddr(address))
		}
	}
	return nil
}

func validateNaiveOutbound(opts *option.NaiveOutboundOptions) error {
	if opts == nil {
		return errors.New("missing naive outbound options")
	}
	if opts.Server == "" || opts.ServerPort == 0 {
		return errors.New("naive outbound requires server and server_port")
	}
	switch opts.QUICCongestionControl {
	case "", "bbr", "bbr2", "cubic", "reno":
	default:
		return fmt.Errorf("unsupported naive quic_congestion_control %q", opts.QUICCongestionControl)
	}
	if opts.TLS == nil || !opts.TLS.Enabled {
		return C.ErrTLSRequired
	}
	if opts.TLS.DisableSNI {
		return errors.New("disable_sni is not supported on naive outbound")
	}
	if opts.TLS.Insecure {
		return errors.New("insecure is not supported on naive outbound")
	}
	if len(opts.TLS.ALPN) > 0 {
		return errors.New("alpn is not supported on naive outbound")
	}
	if opts.TLS.MinVersion != "" {
		return errors.New("min_version is not supported on naive outbound")
	}
	if opts.TLS.MaxVersion != "" {
		return errors.New("max_version is not supported on naive outbound")
	}
	if len(opts.TLS.CipherSuites) > 0 {
		return errors.New("cipher_suites is not supported on naive outbound")
	}
	if len(opts.TLS.CurvePreferences) > 0 {
		return errors.New("curve_preferences is not supported on naive outbound")
	}
	if len(opts.TLS.ClientCertificate) > 0 || opts.TLS.ClientCertificatePath != "" {
		return errors.New("client_certificate is not supported on naive outbound")
	}
	if len(opts.TLS.ClientKey) > 0 || opts.TLS.ClientKeyPath != "" {
		return errors.New("client_key is not supported on naive outbound")
	}
	if opts.TLS.Fragment || opts.TLS.RecordFragment {
		return errors.New("fragment is not supported on naive outbound")
	}
	if opts.TLS.KernelTx || opts.TLS.KernelRx {
		return errors.New("kernel TLS is not supported on naive outbound")
	}
	if opts.TLS.UTLS != nil && opts.TLS.UTLS.Enabled {
		return errors.New("uTLS is not supported on naive outbound")
	}
	if opts.TLS.Reality != nil && opts.TLS.Reality.Enabled {
		return errors.New("reality is not supported on naive outbound")
	}
	return nil
}

// CheckSingBox constructs (without starting listeners) a full sing-box configuration to verify schema and rule validity.
func CheckSingBox(ctx context.Context, content []byte) error {
	// Derive a dedicated cancelable context so unstarted sing-box subsystems (such as
	// route/rule.NewRemoteRuleSet calling context.WithCancel) never remain linked to a
	// long-lived parent context (e.g. Scheduler.Run) and pin the entire box.Box graph in heap.
	checkCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	ctx = include.Context(service.ExtendContext(checkCtx))
	var options option.Options
	if err := sj.UnmarshalContext(ctx, content, &options); err != nil {
		return sanitizeEngineError(err)
	}
	if err := validateWireGuardEndpoints(options.Endpoints); err != nil {
		return sanitizeEngineError(err)
	}
	if !hasNaiveOutbound {
		knownTags := make(map[string]bool, len(options.Outbounds)+len(options.Endpoints))
		for _, out := range options.Outbounds {
			if out.Tag != "" {
				knownTags[out.Tag] = true
			}
		}
		for _, ep := range options.Endpoints {
			if ep.Tag != "" {
				knownTags[ep.Tag] = true
			}
		}
		for i, out := range options.Outbounds {
			if naiveOpts, ok := out.Options.(*option.NaiveOutboundOptions); ok {
				if err := validateNaiveOutbound(naiveOpts); err != nil {
					return sanitizeEngineError(fmt.Errorf("outbound/%s[%s]: %w", out.Type, out.Tag, err))
				}
				if naiveOpts.Detour != "" && !knownTags[naiveOpts.Detour] {
					return sanitizeEngineError(fmt.Errorf("outbound/%s[%s]: detour outbound not found: %s", out.Type, out.Tag, naiveOpts.Detour))
				}
				// Substitute validated naive outbound with a same-tag direct placeholder so box.New
				// still validates all selector/urltest references, route rules, and other outbounds
				// in CGO_ENABLED=0 builds without Cronet.
				options.Outbounds[i] = option.Outbound{
					Type:    C.TypeDirect,
					Tag:     out.Tag,
					Options: &option.DirectOutboundOptions{},
				}
			}
		}
	}
	service.MustRegister[adapter.EndpointManager](ctx, nil)
	instance, err := box.New(box.Options{Context: ctx, Options: options})
	var endpoints []adapter.Endpoint
	if manager := service.FromContext[adapter.EndpointManager](ctx); manager != nil {
		endpoints = manager.Endpoints()
	}
	return errors.Join(sanitizeEngineError(err), closeSingBox(instance, endpoints))
}
