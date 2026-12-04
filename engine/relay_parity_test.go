//go:build !xcproxy_server

package engine

import (
	"bytes"
	"encoding/base64"
	"testing"

	ma "github.com/metacubex/mihomo/adapter"
	"github.com/xiecang/node-quality/v2/codec"
)

func TestRelayCapabilitiesMatchesMihomoSupportUDP(t *testing.T) {
	silenceMihomo()
	wgPriv := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32))
	wgPub := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{2}, 32))
	uuid := "00000000-0000-0000-0000-000000000001"

	cases := []struct {
		name string
		cfg  map[string]any
	}{
		{"ss_tcp", map[string]any{"name": "n", "type": "ss", "server": "192.0.2.1", "port": 443, "cipher": "aes-128-gcm", "password": "p"}},
		{"ss_udp", map[string]any{"name": "n", "type": "ss", "server": "192.0.2.1", "port": 443, "cipher": "aes-128-gcm", "password": "p", "udp": true}},
		{"ssr_udp", map[string]any{"name": "n", "type": "ssr", "server": "192.0.2.1", "port": 443, "cipher": "aes-128-cfb", "password": "p", "protocol": "origin", "obfs": "plain", "udp": true}},
		{"vmess_tcp", map[string]any{"name": "n", "type": "vmess", "server": "192.0.2.1", "port": 443, "uuid": uuid, "alterId": 0, "cipher": "auto"}},
		{"vmess_udp", map[string]any{"name": "n", "type": "vmess", "server": "192.0.2.1", "port": 443, "uuid": uuid, "alterId": 0, "cipher": "auto", "udp": true}},
		{"vless_tcp", map[string]any{"name": "n", "type": "vless", "server": "192.0.2.1", "port": 443, "uuid": uuid}},
		{"vless_udp", map[string]any{"name": "n", "type": "vless", "server": "192.0.2.1", "port": 443, "uuid": uuid, "udp": true}},
		{"trojan_tcp", map[string]any{"name": "n", "type": "trojan", "server": "192.0.2.1", "port": 443, "password": "p"}},
		{"trojan_udp", map[string]any{"name": "n", "type": "trojan", "server": "192.0.2.1", "port": 443, "password": "p", "udp": true}},
		{"trojan_smux", map[string]any{"name": "n", "type": "trojan", "server": "192.0.2.1", "port": 443, "password": "p", "smux": map[string]any{"enabled": true}}},
		{"trojan_smux_only_tcp", map[string]any{"name": "n", "type": "trojan", "server": "192.0.2.1", "port": 443, "password": "p", "smux": map[string]any{"enabled": true, "only-tcp": true}}},
		{"hysteria2", map[string]any{"name": "n", "type": "hysteria2", "server": "192.0.2.1", "port": 443, "password": "p"}},
		{"tuic", map[string]any{"name": "n", "type": "tuic", "server": "192.0.2.1", "port": 443, "uuid": uuid, "password": "p"}},
		{"wireguard_tcp", map[string]any{"name": "n", "type": "wireguard", "server": "192.0.2.1", "port": 51820, "ip": "10.0.0.2", "private-key": wgPriv, "public-key": wgPub}},
		{"wireguard_udp", map[string]any{"name": "n", "type": "wireguard", "server": "192.0.2.1", "port": 51820, "ip": "10.0.0.2", "private-key": wgPriv, "public-key": wgPub, "udp": true}},
		{"socks5_tcp", map[string]any{"name": "n", "type": "socks5", "server": "192.0.2.1", "port": 1080}},
		{"socks5_udp", map[string]any{"name": "n", "type": "socks5", "server": "192.0.2.1", "port": 1080, "udp": true}},
		{"http", map[string]any{"name": "n", "type": "http", "server": "192.0.2.1", "port": 8080}},
		{"ssh", map[string]any{"name": "n", "type": "ssh", "server": "192.0.2.1", "port": 22, "username": "u", "password": "p", "udp": true}},
		{"snell_v2_udp", map[string]any{"name": "n", "type": "snell", "server": "192.0.2.1", "port": 443, "psk": "secret", "version": 2, "udp": true}},
		{"snell_v4_tcp", map[string]any{"name": "n", "type": "snell", "server": "192.0.2.1", "port": 443, "psk": "secret", "version": 4}},
		{"snell_v4_udp", map[string]any{"name": "n", "type": "snell", "server": "192.0.2.1", "port": 443, "psk": "secret", "version": 4, "udp": true}},
		{"anytls_tcp", map[string]any{"name": "n", "type": "anytls", "server": "192.0.2.1", "port": 443, "password": "p"}},
		{"anytls_udp", map[string]any{"name": "n", "type": "anytls", "server": "192.0.2.1", "port": 443, "password": "p", "udp": true}},
		{"direct", map[string]any{"name": "n", "type": "direct"}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			node, err := codec.NewNode(codec.CloneMap(tc.cfg), codec.ClashYAML)
			if err != nil {
				t.Fatal(err)
			}
			got := RelayCapabilities(node).SupportsUDP

			cfg, err := codec.ClashConfig(node)
			if err != nil {
				t.Fatal(err)
			}
			want := false
			if validateMihomoConfig(cfg) == nil {
				cfg["name"] = node.Key
				delete(cfg, "dialer-proxy")
				if proxy, err := ma.ParseProxy(cfg); err == nil && proxy != nil {
					want = proxy.SupportUDP()
					_ = proxy.Close()
				}
			}
			if got != want {
				t.Fatalf("%s: static SupportsUDP=%v != mihomo SupportUDP=%v", tc.name, got, want)
			}
		})
	}
}
