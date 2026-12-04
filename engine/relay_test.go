package engine

import (
	"bytes"
	"encoding/base64"
	"testing"

	"github.com/xiecang/node-quality/v2/codec"
)

func TestRelayCapabilities(t *testing.T) {
	wgNode, err := codec.NewNode(map[string]any{
		"name": "wg", "type": "wireguard", "server": "192.0.2.1", "port": 51820,
		"ip":          "10.0.0.2",
		"private-key": base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32)),
		"public-key":  base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{2}, 32)),
		"udp":         true,
	}, codec.ClashYAML)
	if err != nil {
		t.Fatal(err)
	}
	for range 5 {
		info := RelayCapabilities(wgNode)
		if !info.SupportsTCP || !info.SupportsUDP || !info.RequiresUDP {
			t.Fatalf("unexpected wireguard relay info: %+v", info)
		}
	}

	httpNode, err := codec.NewNode(map[string]any{"name": "h", "type": "http", "server": "192.0.2.1", "port": 8080}, codec.ClashYAML)
	if err != nil {
		t.Fatal(err)
	}
	if got := RelayCapabilities(httpNode); got.SupportsTCP || got.SupportsUDP || got.RequiresUDP {
		t.Fatalf("unexpected http relay info: %+v", got)
	}

	socksUDP, err := codec.NewNode(map[string]any{"name": "s5", "type": "socks5", "server": "192.0.2.1", "port": 1080, "udp": true}, codec.ClashYAML)
	if err != nil {
		t.Fatal(err)
	}
	if got := RelayCapabilities(socksUDP); !got.SupportsTCP || !got.SupportsUDP || got.RequiresUDP {
		t.Fatalf("unexpected socks5 UDP relay info: %+v", got)
	}

	udpCases := []struct {
		name        string
		cfg         map[string]any
		wantReqUDP  bool
		wantSuppUDP bool
	}{
		{"hy2", map[string]any{"name": "x", "type": "hysteria2", "server": "192.0.2.1", "port": 443, "password": "p"}, true, true},
		{"tuic", map[string]any{"name": "x", "type": "tuic", "server": "192.0.2.1", "port": 443, "uuid": "00000000-0000-0000-0000-000000000001", "password": "p"}, true, true},
		{"masque_default", map[string]any{"name": "x", "type": "masque", "server": "192.0.2.1", "port": 443}, true, false},
		{"masque_udp", map[string]any{"name": "x", "type": "masque", "server": "192.0.2.1", "port": 443, "udp": true}, true, true},
		{"masque_l4proxy_disables_udp", map[string]any{"name": "x", "type": "masque", "server": "192.0.2.1", "port": 443, "network": "h3-l4proxy", "udp": true}, true, false},
		{"masque_h2", map[string]any{"name": "x", "type": "masque", "server": "192.0.2.1", "port": 443, "network": "h2"}, false, false},
		{"mieru_udp", map[string]any{"name": "x", "type": "mieru", "server": "192.0.2.1", "port": 443, "transport": "udp"}, true, false},
		{"mieru_tcp", map[string]any{"name": "x", "type": "mieru", "server": "192.0.2.1", "port": 443, "transport": "TCP"}, false, false},
		{"trusttunnel_quic", map[string]any{"name": "x", "type": "trusttunnel", "server": "192.0.2.1", "port": 443, "quic": true}, true, false},
		{"ss_kcptun", map[string]any{"name": "x", "type": "ss", "server": "192.0.2.1", "port": 443, "cipher": "aes-128-gcm", "password": "p", "plugin": "kcptun"}, true, false},
		{"vmess_quic", map[string]any{"name": "x", "type": "vmess", "server": "192.0.2.1", "port": 443, "uuid": "00000000-0000-0000-0000-000000000001", "network": "quic"}, true, false},
		{"ssh_udp_ignored", map[string]any{"name": "x", "type": "ssh", "server": "192.0.2.1", "port": 22, "username": "u", "password": "p", "udp": true}, false, false},
		{"snell_v2_udp_rejected", map[string]any{"name": "x", "type": "snell", "server": "192.0.2.1", "port": 443, "psk": "secret", "version": 2, "udp": true}, false, false},
		{"snell_v4_udp_allowed", map[string]any{"name": "x", "type": "snell", "server": "192.0.2.1", "port": 443, "psk": "secret", "version": 4, "udp": true}, false, true},
		{"trojan_smux_enables_udp", map[string]any{"name": "x", "type": "trojan", "server": "192.0.2.1", "port": 443, "password": "p", "udp": false, "smux": map[string]any{"enabled": true}}, false, true},
		{"trojan_smux_only_tcp", map[string]any{"name": "x", "type": "trojan", "server": "192.0.2.1", "port": 443, "password": "p", "udp": false, "smux": map[string]any{"enabled": true, "only-tcp": true}}, false, false},
	}
	for _, tc := range udpCases {
		n := codec.Node{Key: "k-" + tc.name, Format: codec.ClashYAML, Config: tc.cfg}
		got := RelayCapabilities(n)
		if got.RequiresUDP != tc.wantReqUDP {
			t.Fatalf("%s: RequiresUDP=%v want=%v", tc.name, got.RequiresUDP, tc.wantReqUDP)
		}
		if got.SupportsUDP != tc.wantSuppUDP {
			t.Fatalf("%s: SupportsUDP=%v want=%v", tc.name, got.SupportsUDP, tc.wantSuppUDP)
		}
	}
}
