//go:build !xcproxy_server

package engine

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"runtime"
	"sync"

	ma "github.com/metacubex/mihomo/adapter"
	mdialer "github.com/metacubex/mihomo/component/dialer"
	_ "github.com/metacubex/mihomo/config" // Registers dns.ParseNameServer required by WireGuard/Masque outbounds.
	mc "github.com/metacubex/mihomo/constant"
	mlog "github.com/metacubex/mihomo/log"
	"github.com/xiecang/node-quality/v2/codec"
)

var silenceMihomoOnce sync.Once

func silenceMihomo() {
	silenceMihomoOnce.Do(func() {
		mlog.SetLevel(mlog.SILENT)
		mdialer.DisableTFO = true
	})
}

func (b *Batch) openMihomo(nodes []codec.Node) error {
	silenceMihomo()
	proxies := make(map[string]mc.Proxy, len(nodes))
	byKey := make(map[string]codec.Node, len(nodes))
	var roots []codec.Node
	var chained []codec.Node
	seen := make(map[string]bool, len(nodes))
	for _, n := range nodes {
		byKey[n.Key] = n
		if seen[n.Key] {
			continue
		}
		seen[n.Key] = true
		if len(n.Dependencies) == 0 {
			roots = append(roots, n)
		} else {
			chained = append(chained, n)
		}
	}

	parseOne := func(n codec.Node, options ...ma.ProxyOption) (mc.Proxy, error) {
		config, err := codec.ClashConfig(n)
		if err != nil {
			return nil, sanitizeEngineError(err)
		}
		if err := validateMihomoConfig(config); err != nil {
			return nil, err
		}
		delete(config, "tfo")
		config["name"] = n.Key
		if len(options) > 0 {
			delete(config, "dialer-proxy")
		}
		p, err := ma.ParseProxy(config, options...)
		if err != nil {
			return nil, sanitizeEngineError(fmt.Errorf("%s: construct Mihomo outbound: %w", n.Key, err))
		}
		return p, nil
	}

	register := func(key string, p mc.Proxy) {
		proxies[key] = p
		b.mihomoClosers = append(b.mihomoClosers, p)
		b.dialers[key] = func(ctx context.Context, network, address string) (net.Conn, error) {
			if network != "tcp" && network != "tcp4" && network != "tcp6" {
				return nil, fmt.Errorf("unsupported network %s", network)
			}
			metadata := &mc.Metadata{NetWork: mc.TCP}
			if err := metadata.SetRemoteAddress(address); err != nil {
				return nil, err
			}
			return p.DialContext(ctx, metadata)
		}
	}

	// Build dependency-free root nodes concurrently while registering them in deterministic order.
	if len(roots) > 1 {
		type builtRoot struct {
			proxy mc.Proxy
			err   error
		}
		results := make([]builtRoot, len(roots))
		workers := min(min(runtime.GOMAXPROCS(0), 8), len(roots))
		jobs := make(chan int, len(roots))
		for i := range roots {
			jobs <- i
		}
		close(jobs)
		var wg sync.WaitGroup
		for range workers {
			wg.Go(func() {
				for idx := range jobs {
					p, err := parseOne(roots[idx])
					results[idx] = builtRoot{proxy: p, err: err}
				}
			})
		}
		wg.Wait()
		for i, n := range roots {
			if results[i].err != nil {
				b.failures[n.Key] = results[i].err
			} else {
				register(n.Key, results[i].proxy)
			}
		}
	} else if len(roots) == 1 {
		p, err := parseOne(roots[0])
		if err != nil {
			b.failures[roots[0].Key] = err
		} else {
			register(roots[0].Key, p)
		}
	}

	var build func(string) (mc.Proxy, error)
	build = func(key string) (mc.Proxy, error) {
		if p, ok := proxies[key]; ok {
			return p, nil
		}
		if err, failed := b.failures[key]; failed {
			return nil, err
		}
		n := byKey[key]
		if len(n.Dependencies) > 1 {
			return nil, fmt.Errorf("%s: only one dialer dependency is supported", key)
		}
		var options []ma.ProxyOption
		if len(n.Dependencies) == 1 {
			dependency, err := build(n.Dependencies[0])
			if err != nil {
				return nil, err
			}
			options = append(options, ma.WithDialerForAPI(mihomoDialer{dependency}))
		}
		p, err := parseOne(n, options...)
		if err != nil {
			return nil, err
		}
		register(key, p)
		return p, nil
	}
	for _, n := range chained {
		if _, err := build(n.Key); err != nil {
			b.failures[n.Key] = err
		}
	}
	return nil
}

type mihomoDialer struct{ proxy mc.Proxy }

func (d mihomoDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if network != "tcp" && network != "tcp4" && network != "tcp6" {
		return nil, fmt.Errorf("unsupported network %s", network)
	}
	metadata := &mc.Metadata{NetWork: mc.TCP}
	if err := metadata.SetRemoteAddress(address); err != nil {
		return nil, err
	}
	return d.proxy.DialContext(ctx, metadata)
}

func (d mihomoDialer) ListenPacket(ctx context.Context, network, address string, remote netip.AddrPort) (net.PacketConn, error) {
	metadata := &mc.Metadata{NetWork: mc.UDP}
	if err := metadata.SetRemoteAddress(remote.String()); err != nil {
		return nil, err
	}
	return d.proxy.ListenPacketContext(ctx, metadata)
}
