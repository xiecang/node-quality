//go:build !xcproxy_server

package engine

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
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

	parseOne := func(n codec.Node, baseDialer mc.Dialer) (mc.Proxy, io.Closer, error) {
		config, err := codec.ClashConfig(n)
		if err != nil {
			return nil, nil, sanitizeEngineError(err)
		}
		if err := validateMihomoConfig(config); err != nil {
			return nil, nil, err
		}
		delete(config, "tfo")
		config["name"] = n.Key
		var options []ma.ProxyOption
		var extraCloser io.Closer
		if baseDialer != nil {
			delete(config, "dialer-proxy")
		}
		if kind, _ := config["type"].(string); kind == "tuic" {
			underlying := baseDialer
			if underlying == nil {
				underlying = mdialer.NewDialer()
			}
			tracker := &trackingPacketDialer{base: underlying}
			options = append(options, ma.WithDialerForAPI(tracker))
			extraCloser = tracker
		} else if baseDialer != nil {
			options = append(options, ma.WithDialerForAPI(baseDialer))
		}
		p, err := ma.ParseProxy(config, options...)
		if err != nil {
			if extraCloser != nil {
				_ = extraCloser.Close()
			}
			return nil, nil, sanitizeEngineError(fmt.Errorf("%s: construct Mihomo outbound: %w", n.Key, err))
		}
		return p, extraCloser, nil
	}

	register := func(key string, p mc.Proxy, extraCloser io.Closer) {
		proxies[key] = p
		b.mihomoClosers = append(b.mihomoClosers, p)
		if extraCloser != nil {
			b.mihomoClosers = append(b.mihomoClosers, extraCloser)
		}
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
			proxy  mc.Proxy
			closer io.Closer
			err    error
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
					p, closer, err := parseOne(roots[idx], nil)
					results[idx] = builtRoot{proxy: p, closer: closer, err: err}
				}
			})
		}
		wg.Wait()
		for i, n := range roots {
			if results[i].err != nil {
				b.failures[n.Key] = results[i].err
			} else {
				register(n.Key, results[i].proxy, results[i].closer)
			}
		}
	} else if len(roots) == 1 {
		p, closer, err := parseOne(roots[0], nil)
		if err != nil {
			b.failures[roots[0].Key] = err
		} else {
			register(roots[0].Key, p, closer)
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
		var baseDialer mc.Dialer
		if len(n.Dependencies) == 1 {
			dependency, err := build(n.Dependencies[0])
			if err != nil {
				return nil, err
			}
			baseDialer = mihomoDialer{dependency}
		}
		p, closer, err := parseOne(n, baseDialer)
		if err != nil {
			return nil, err
		}
		register(key, p, closer)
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

// trackingPacketDialer tracks PacketConns opened by Mihomo outbounds that lack an
// explicit Close() method (TUIC v4/v5) so Batch.Close tears down their UDP sockets
// and QUIC transports immediately instead of leaking via the handleMessage finalizer cycle.
type trackingPacketDialer struct {
	base   mc.Dialer
	mu     sync.Mutex
	closed bool
	conns  []net.PacketConn
}

func (d *trackingPacketDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	return d.base.DialContext(ctx, network, address)
}

func (d *trackingPacketDialer) ListenPacket(ctx context.Context, network, address string, remote netip.AddrPort) (net.PacketConn, error) {
	d.mu.Lock()
	closed := d.closed
	d.mu.Unlock()
	if closed {
		return nil, net.ErrClosed
	}
	pc, err := d.base.ListenPacket(ctx, network, address, remote)
	if err != nil {
		return nil, err
	}
	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		_ = pc.Close()
		return nil, net.ErrClosed
	}
	d.conns = append(d.conns, pc)
	d.mu.Unlock()
	return pc, nil
}

func (d *trackingPacketDialer) Close() error {
	d.mu.Lock()
	d.closed = true
	conns := d.conns
	d.conns = nil
	d.mu.Unlock()
	var err error
	for _, pc := range conns {
		if e := pc.Close(); e != nil && !errors.Is(e, os.ErrClosed) && !errors.Is(e, net.ErrClosed) {
			err = errors.Join(err, e)
		}
	}
	return err
}
