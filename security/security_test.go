package security

import (
	"context"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/xiecang/node-quality/v2/codec"
	"github.com/xiecang/node-quality/v2/engine"
)

func TestNormalizeVerifiesCertificatesAndForcesTLSAndRekeysWholePath(t *testing.T) {
	decoded, err := codec.Decode([]byte(`proxies:
 - {name: entry, type: trojan, server: test.invalid, port: 443, password: test, skip-cert-verify: true}
 - {name: exit, type: vless, server: exit.invalid, port: 443, uuid: 00000000-0000-0000-0000-000000000001, tls: true, skip-cert-verify: true, dialer-proxy: entry}
 - {name: upgraded-http, type: http, server: test.invalid, port: 443}
 - {name: upgraded-vmess, type: vmess, server: test.invalid, port: 443, uuid: 00000000-0000-0000-0000-000000000001, cipher: auto, alterId: 0}
 - {name: legacy-ss, type: ss, server: test.invalid, port: 8388, cipher: aes-128-cfb, password: secret}
`))
	if err != nil {
		t.Fatal(err)
	}
	// DefaultPolicy (stateless / unmeasured) drops non-TLS http/vmess instead of speculatively mutating them.
	statelessFixed, _, err := NormalizeGraph(decoded.Nodes)
	if err != nil || len(statelessFixed) != 2 {
		t.Fatalf("DefaultPolicy stateless normalized=%d want 2 err=%v", len(statelessFixed), err)
	}
	// UpgradePolicy (measured ingestion) upgrades TLS-capable protocols to tls=true + strict verification.
	fixed, replacements, err := UpgradePolicy().NormalizeGraph(decoded.Nodes)
	if err != nil || len(fixed) != 4 {
		t.Fatalf("UpgradePolicy normalized=%v err=%v", len(fixed), err)
	}
	if err := CheckGraph(fixed); err != nil {
		t.Fatal(err)
	}
	byName := make(map[string]codec.Node, len(fixed))
	for _, n := range fixed {
		byName[n.Name] = n
	}
	if byName["upgraded-http"].Config["tls"] != true {
		t.Fatalf("http proxy did not get tls=true: %+v", byName["upgraded-http"].Config)
	}
	if byName["upgraded-vmess"].Config["tls"] != true {
		t.Fatalf("vmess proxy did not get tls=true: %+v", byName["upgraded-vmess"].Config)
	}
	for _, original := range decoded.Nodes {
		if original.Name == "legacy-ss" {
			if replacements[original.Key] != "" {
				t.Fatal("legacy non-AEAD SS retained under UpgradePolicy")
			}
			continue
		}
		if replacements[original.Key] == original.Key {
			t.Fatalf("identity reused for rewritten node %s", original.Name)
		}
		if original.Name == "entry" && original.Config["skip-cert-verify"] != true {
			t.Fatal("original modified")
		}
		if original.Name == "upgraded-http" && original.Config["tls"] != nil {
			t.Fatal("original http modified")
		}
	}
	if byName["exit"].Dependencies[0] != byName["entry"].Key {
		t.Fatal("dependency identity not replaced")
	}
}

func TestConfigurablePolicyAllowsPlaintextWhenOptedOut(t *testing.T) {
	decoded, err := codec.Decode([]byte(`proxies:
 - {name: plain-http, type: http, server: test.invalid, port: 443}
 - {name: plain-socks, type: socks5, server: test.invalid, port: 1080}
 - {name: plain-vless, type: vless, server: test.invalid, port: 443, uuid: 00000000-0000-0000-0000-000000000001}
 - {name: plain-vmess, type: vmess, server: test.invalid, port: 443, uuid: 00000000-0000-0000-0000-000000000001, cipher: auto, alterId: 0}
 - {name: legacy-ss, type: ss, server: test.invalid, port: 8388, cipher: aes-128-cfb, password: secret}
 - {name: legacy-vmess, type: vmess, server: test.invalid, port: 443, uuid: 00000000-0000-0000-0000-000000000001, cipher: none, alterId: 16}
 - {name: insecure-trojan, type: trojan, server: test.invalid, port: 443, password: test, skip-cert-verify: true}
`))
	if err != nil {
		t.Fatal(err)
	}

	tlsOnly := Policy{RequireEncryption: false, StrictTLS: true}
	normalized, err := tlsOnly.Normalize(decoded.Nodes)
	if err != nil {
		t.Fatal(err)
	}
	if len(normalized) != len(decoded.Nodes) {
		t.Fatalf("tlsOnly policy dropped plaintext/legacy nodes: got=%d want=%d", len(normalized), len(decoded.Nodes))
	}
	if err := tlsOnly.CheckGraph(normalized); err != nil {
		t.Fatalf("tlsOnly CheckGraph failed after Normalize: %v", err)
	}
	for _, n := range normalized {
		if n.Name == "insecure-trojan" && n.Config["skip-cert-verify"] != false {
			t.Fatalf("tlsOnly did not rewrite skip-cert-verify: %+v", n.Config)
		}
		if n.Name == "plain-http" && n.Config["tls"] == true {
			t.Fatalf("tlsOnly unexpectedly forced TLS on plain-http: %+v", n.Config)
		}
	}

	permissive := Policy{}
	for _, n := range decoded.Nodes {
		if err := permissive.Check(n); err != nil {
			t.Fatalf("permissive policy rejected node %s: %v", n.Name, err)
		}
	}
	// DefaultPolicy enforces TLS without speculative upgrade (only trojan survives).
	strict, err := Normalize(decoded.Nodes)
	if err != nil {
		t.Fatal(err)
	}
	if len(strict) != 1 || strict[0].Name != "insecure-trojan" {
		t.Fatalf("DefaultPolicy unexpected survivors (%d): %+v", len(strict), strict)
	}
	// UpgradePolicy upgrades TLS-capable protocols to tls=true + strict cert verify,
	// while still rejecting legacy non-AEAD SS and legacy non-AEAD VMess.
	upgraded, err := UpgradePolicy().Normalize(decoded.Nodes)
	if err != nil {
		t.Fatal(err)
	}
	if len(upgraded) != 5 {
		t.Fatalf("UpgradePolicy unexpected survivors (%d): %+v", len(upgraded), upgraded)
	}
	for _, n := range upgraded {
		if !HasExternalTLS(n) {
			t.Fatalf("UpgradePolicy survivor %s missing external TLS: %+v", n.Name, n.Config)
		}
	}
}

func TestSecureEncryptionBoundary(t *testing.T) {
	for _, config := range []map[string]any{
		nil,
		{"type": "http"}, {"type": "http", "tls": false},
		{"type": "http", "tls": map[string]any{"enabled": true}}, // wrong schema for ClashYAML
		{"type": "socks5"}, {"type": "vless"},
		{"type": "vmess", "cipher": "auto", "alterId": 0},
		{"type": "vmess", "cipher": "aes-128-gcm", "alterId": 0, "tls": false},
		{"type": "ss", "cipher": "none"}, {"type": "ss", "cipher": "aes-128-cfb"},
		{"type": "vmess", "cipher": "none", "tls": true},
		{"type": "vmess", "cipher": "aes-128-gcm", "alterId": 1, "tls": true},
		{"type": "vmess", "cipher": "auto", "alter_id": "16", "tls": true},
		{"type": "trojan", "skip-cert-verify": "false"},
		{"type": "trojan", "skip-cert-verify": true},
		{"type": "trojan", "tls": "false"},
		{"type": "trojan", "tls": "0"},
		{"type": "trojan", "tls": 0},
		{"type": "trojan", "tls": map[string]any{"enabled": false}},
		{"type": "ss", "cipher": "aes-128-gcm", "plugin-opts": map[string]any{"skip-cert-verify": true}},
	} {
		if Check(codec.Node{Format: codec.ClashYAML, Config: config}) == nil {
			t.Errorf("unsafe Clash config accepted: %v", config)
		}
	}
	// Format-mismatched SingBoxJSON boolean tls must fail Check and be normalized by UpgradePolicy.
	if Check(codec.Node{Format: codec.SingBoxJSON, Config: map[string]any{"type": "trojan", "tls": true}}) == nil {
		t.Fatal("SingBoxJSON boolean tls accepted by Check")
	}
	if err := Check(codec.Node{Format: codec.ClashYAML, Config: map[string]any{"type": "http", "tls": true}}); err != nil {
		t.Fatalf("HTTPS proxy rejected: %v", err)
	}
	if err := Check(codec.Node{Format: codec.ClashYAML, Config: map[string]any{"type": "vmess", "cipher": "AES-128-GCM", "alterId": 0, "tls": true}}); err != nil {
		t.Fatalf("uppercase AEAD TLS VMess cipher rejected: %v", err)
	}
	// Native Clash trojan without explicit tls key must keep its identity unchanged under UpgradePolicy.
	trojanOrig, err := codec.NewNode(map[string]any{"name": "tr-keep", "type": "trojan", "server": "example.invalid", "port": 443, "password": "pw"}, codec.ClashYAML)
	if err != nil {
		t.Fatal(err)
	}
	trojanFixed, err := UpgradePolicy().Normalize([]codec.Node{trojanOrig})
	if err != nil || len(trojanFixed) != 1 || trojanFixed[0].Key != trojanOrig.Key {
		t.Fatalf("valid trojan identity unexpectedly changed: orig=%s got=%+v err=%v", trojanOrig.Key, trojanFixed, err)
	}
	// SingBoxJSON vmess without tls gets tls.enabled=true while preserving existing tls subkeys.
	sbNode, err := codec.NewNode(map[string]any{
		"type": "vmess", "tag": "sb-vm", "server": "example.invalid", "server_port": 443,
		"uuid": "00000000-0000-0000-0000-000000000001", "security": "auto",
		"tls": map[string]any{"enabled": false, "server_name": "cdn.example.invalid", "insecure": true},
	}, codec.SingBoxJSON)
	if err != nil {
		t.Fatal(err)
	}
	sbFixed, err := UpgradePolicy().Normalize([]codec.Node{sbNode})
	if err != nil || len(sbFixed) != 1 {
		t.Fatalf("sing-box vmess force-TLS failed: %+v err=%v", sbFixed, err)
	}
	sbTLS := sbFixed[0].Config["tls"].(map[string]any)
	if sbTLS["enabled"] != true || sbTLS["insecure"] != false || sbTLS["server_name"] != "cdn.example.invalid" {
		t.Fatalf("sing-box vmess tls normalization unexpected: %+v", sbTLS)
	}
	// SingBoxJSON socks has no tls schema field and must be dropped rather than mutated into invalid JSON.
	sbSocks, err := codec.NewNode(map[string]any{"type": "socks", "tag": "sb-socks", "server": "example.invalid", "server_port": 1080}, codec.SingBoxJSON)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := UpgradePolicy().Normalize([]codec.Node{sbSocks}); err != nil || len(got) != 0 {
		t.Fatalf("expected SingBoxJSON socks to be dropped cleanly, got=%+v err=%v", got, err)
	}
	// HasExternalTLS distinguishes outer TLS/REALITY wrappers from bare protocols across both formats.
	if !HasExternalTLS(trojanOrig) ||
		!HasExternalTLS(codec.Node{Format: codec.ClashYAML, Config: map[string]any{"type": "hysteria2"}}) ||
		!HasExternalTLS(codec.Node{Format: codec.ClashYAML, Config: map[string]any{"type": "http", "tls": true}}) ||
		!HasExternalTLS(codec.Node{Format: codec.ClashYAML, Config: map[string]any{"type": "vless", "reality-opts": map[string]any{"public-key": "abc"}}}) ||
		!HasExternalTLS(codec.Node{Format: codec.ClashYAML, Config: map[string]any{"type": "ss", "cipher": "aes-256-gcm", "plugin": "shadow-tls"}}) ||
		!HasExternalTLS(codec.Node{Format: codec.ClashYAML, Config: map[string]any{"type": "ss", "cipher": "aes-256-gcm", "plugin": "v2ray-plugin", "plugin-opts": map[string]any{"tls": true}}}) ||
		!HasExternalTLS(codec.Node{Format: codec.ClashYAML, Config: map[string]any{"type": "ss", "cipher": "aes-256-gcm", "plugin": "gost-plugin", "plugin-opts": map[string]any{"tls": true}}}) ||
		!HasExternalTLS(codec.Node{Format: codec.SingBoxJSON, Config: map[string]any{"type": "shadowsocks", "method": "aes-256-gcm", "plugin": "v2ray-plugin", "plugin_opts": "mode=websocket;tls;host=example.com"}}) {
		t.Fatal("HasExternalTLS returned false for external-TLS node")
	}
	if HasExternalTLS(codec.Node{Format: codec.ClashYAML, Config: map[string]any{"type": "ss", "cipher": "aes-256-gcm"}}) ||
		HasExternalTLS(codec.Node{Format: codec.ClashYAML, Config: map[string]any{"type": "ss", "cipher": "aes-256-gcm", "plugin": "obfs", "plugin-opts": map[string]any{"mode": "tls"}}}) ||
		HasExternalTLS(codec.Node{Format: codec.ClashYAML, Config: map[string]any{"type": "vless", "reality-opts": map[string]any{}}}) ||
		HasExternalTLS(codec.Node{Format: codec.ClashYAML, Config: map[string]any{"type": "http", "reality-opts": map[string]any{"public-key": "abc"}}}) ||
		HasExternalTLS(codec.Node{Format: codec.ClashYAML, Config: map[string]any{"type": "trojan", "tls": map[string]any{"enabled": false}}}) ||
		HasExternalTLS(codec.Node{Format: codec.ClashYAML, Config: map[string]any{"type": "wireguard"}}) ||
		HasExternalTLS(codec.Node{Format: codec.ClashYAML, Config: map[string]any{"type": "vmess", "cipher": "auto"}}) {
		t.Fatal("HasExternalTLS returned true for bare/invalid protocol node")
	}
	wsNode, err := codec.NewNode(map[string]any{
		"name": "ws-headers", "type": "vless", "server": "example.invalid", "port": 443,
		"uuid": "00000000-0000-0000-0000-000000000001", "tls": true, "skip_cert_verify": true,
		"ws-opts": map[string]any{"headers": map[string]any{"Host": "example.invalid", "insecure": "1"}},
	}, codec.ClashYAML)
	if err != nil {
		t.Fatal(err)
	}
	wsFixed, err := Normalize([]codec.Node{wsNode})
	if err != nil || len(wsFixed) != 1 || wsFixed[0].Config["skip_cert_verify"] != false || wsFixed[0].Config["ws-opts"].(map[string]any)["headers"].(map[string]any)["insecure"] != "1" {
		t.Fatalf("headers modified or skip_cert_verify not normalized: %+v %v", wsFixed, err)
	}
	node, err := codec.NewNode(map[string]any{"type": "trojan", "tls": map[string]any{"enabled": true, "insecure": true}, "tag": "native"}, codec.SingBoxJSON)
	if err != nil {
		t.Fatal(err)
	}
	fixed, err := Normalize([]codec.Node{node})
	if err != nil || len(fixed) != 1 || fixed[0].Key == node.Key || fixed[0].Config["tls"].(map[string]any)["insecure"] != false || node.Config["tls"].(map[string]any)["insecure"] != true {
		t.Fatal("native TLS normalization", err)
	}

	// UpgradePolicy skips speculative TLS upgrades on well-known plaintext-only HTTP ports
	// (e.g. 80, 8080, 2086, 2095), while retaining explicit tls=true inputs and upgrading non-HTTP ports.
	for _, port := range []int{80, 8080, 8880, 2052, 2082, 2086, 2095} {
		plainHTTPPort, err := codec.NewNode(map[string]any{
			"name": "vmess-plain-http-port", "type": "vmess", "server": "example.invalid", "port": port,
			"uuid": "00000000-0000-0000-0000-000000000001", "cipher": "auto",
		}, codec.ClashYAML)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := UpgradePolicy().Normalize([]codec.Node{plainHTTPPort}); err != nil || len(got) != 0 {
			t.Fatalf("expected non-TLS vmess on plaintext HTTP port %d to be dropped by UpgradePolicy, got=%+v err=%v", port, got, err)
		}
	}
	explicitTLS80, err := codec.NewNode(map[string]any{
		"name": "vmess-explicit-tls-80", "type": "vmess", "server": "example.invalid", "port": 80,
		"uuid": "00000000-0000-0000-0000-000000000001", "cipher": "auto", "tls": true,
	}, codec.ClashYAML)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := UpgradePolicy().Normalize([]codec.Node{explicitTLS80}); err != nil || len(got) != 1 || got[0].Config["tls"] != true {
		t.Fatalf("expected explicit tls=true on port 80 to be preserved, got=%+v err=%v", got, err)
	}
	nonHTTPPort, err := codec.NewNode(map[string]any{
		"name": "vmess-45751", "type": "vmess", "server": "example.invalid", "port": 45751,
		"uuid": "00000000-0000-0000-0000-000000000001", "cipher": "auto",
	}, codec.ClashYAML)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := UpgradePolicy().Normalize([]codec.Node{nonHTTPPort}); err != nil || len(got) != 1 || got[0].Config["tls"] != true {
		t.Fatalf("expected non-TLS vmess on port 45751 to be upgraded to tls=true, got=%+v err=%v", got, err)
	}
}

func TestForcedTLSHTTPProxyEnforcedByBothCores(t *testing.T) {
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.StartTLS()
	defer server.Close()
	host, portText, err := net.SplitHostPort(server.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		t.Fatal(err)
	}
	// Plain HTTP proxy input is upgraded to tls=true + strict verification by UpgradePolicy,
	// and both cores must dial it over TLS and reject the self-signed test certificate.
	node, err := codec.NewNode(map[string]any{"name": "http-upgrade", "type": "http", "server": host, "port": port, "sni": "example.invalid"}, codec.ClashYAML)
	if err != nil {
		t.Fatal(err)
	}
	secure, err := UpgradePolicy().Normalize([]codec.Node{node})
	if err != nil || len(secure) != 1 || secure[0].Config["tls"] != true {
		t.Fatalf("expected upgraded HTTPS proxy, got %+v err=%v", secure, err)
	}
	for _, core := range []engine.Core{engine.Mihomo, engine.SingBox} {
		t.Run(string(core), func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			batch, err := engine.OpenBatch(ctx, secure, core)
			if err != nil {
				t.Fatal(err)
			}
			defer batch.Close()
			dial, err := batch.Dialer(secure[0].Key)
			if err != nil {
				t.Fatal(err)
			}
			conn, err := dial(ctx, "tcp", "example.com:443")
			if conn != nil {
				conn.Close()
			}
			if err == nil || !strings.Contains(strings.ToLower(err.Error()), "certificate") {
				t.Fatalf("upgraded HTTPS proxy did not enforce TLS certificate verification on %s: %v", core, err)
			}
		})
	}
}

func TestStrictCertificatePolicyIsEnforcedByBothCores(t *testing.T) {
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.StartTLS()
	defer server.Close()
	host, portText, err := net.SplitHostPort(server.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		t.Fatal(err)
	}
	node, err := codec.NewNode(map[string]any{"name": "strict", "type": "trojan", "server": host, "port": port, "password": "fixture", "sni": "example.invalid", "skip-cert-verify": true}, codec.ClashYAML)
	if err != nil {
		t.Fatal(err)
	}
	secure, err := Normalize([]codec.Node{node})
	if err != nil {
		t.Fatal(err)
	}
	for _, core := range []engine.Core{engine.Mihomo, engine.SingBox} {
		t.Run(string(core), func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			batch, err := engine.OpenBatch(ctx, secure, core)
			if err != nil {
				t.Fatal(err)
			}
			defer batch.Close()
			dial, err := batch.Dialer(secure[0].Key)
			if err != nil {
				t.Fatal(err)
			}
			conn, err := dial(ctx, "tcp", "example.com:443")
			if conn != nil {
				conn.Close()
			}
			if err == nil || !strings.Contains(strings.ToLower(err.Error()), "certificate") {
				t.Fatalf("strict TLS did not reject the untrusted certificate: %v", err)
			}
		})
	}
}
