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

func TestNormalizeVerifiesCertificatesAndRekeysWholePath(t *testing.T) {
	decoded, err := codec.Decode([]byte(`proxies:
 - {name: entry, type: trojan, server: test.invalid, port: 443, password: test, skip-cert-verify: true}
 - {name: exit, type: vless, server: exit.invalid, port: 443, uuid: 00000000-0000-0000-0000-000000000001, tls: true, skip-cert-verify: true, dialer-proxy: entry}
 - {name: unwanted, type: http, server: test.invalid, port: 80}
`))
	if err != nil {
		t.Fatal(err)
	}
	fixed, replacements, err := NormalizeGraph(decoded.Nodes)
	if err != nil || len(fixed) != 2 {
		t.Fatalf("normalized=%v err=%v", len(fixed), err)
	}
	if err := CheckGraph(fixed); err != nil {
		t.Fatal(err)
	}
	for _, original := range decoded.Nodes {
		if original.Config["type"] == "http" {
			if replacements[original.Key] != "" {
				t.Fatal("HTTP retained under DefaultPolicy")
			}
			continue
		}
		if replacements[original.Key] == original.Key || original.Config["skip-cert-verify"] != true {
			t.Fatal("identity reused or original modified")
		}
	}
	if fixed[1].Dependencies[0] != fixed[0].Key {
		t.Fatal("dependency identity not replaced")
	}
}

func TestConfigurablePolicyAllowsPlaintextWhenOptedOut(t *testing.T) {
	decoded, err := codec.Decode([]byte(`proxies:
 - {name: plain-http, type: http, server: test.invalid, port: 80}
 - {name: plain-socks, type: socks5, server: test.invalid, port: 1080}
 - {name: plain-vless, type: vless, server: test.invalid, port: 443, uuid: 00000000-0000-0000-0000-000000000001}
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
	}

	permissive := Policy{}
	for _, n := range decoded.Nodes {
		if err := permissive.Check(n); err != nil {
			t.Fatalf("permissive policy rejected node %s: %v", n.Name, err)
		}
	}
	// DefaultPolicy enforces mandatory encryption (only trojan survives after TLS rewrite).
	strict, err := Normalize(decoded.Nodes)
	if err != nil {
		t.Fatal(err)
	}
	if len(strict) != 1 || strict[0].Name != "insecure-trojan" {
		t.Fatalf("DefaultPolicy unexpected survivors: %+v", strict)
	}
}

func TestSecureEncryptionBoundary(t *testing.T) {
	for _, config := range []map[string]any{
		nil,
		{"type": "http", "tls": true}, {"type": "socks5"}, {"type": "vless"},
		{"type": "ss", "cipher": "none"}, {"type": "ss", "cipher": "aes-128-cfb"},
		{"type": "vmess", "cipher": "none"},
		{"type": "vmess", "cipher": "aes-128-gcm", "alterId": 1},
		{"type": "vmess", "cipher": "auto", "alter_id": "16"},
		{"type": "trojan", "skip-cert-verify": "false"},
		{"type": "trojan", "skip-cert-verify": true},
		{"type": "trojan", "tls": "false"},
		{"type": "trojan", "tls": "0"},
		{"type": "trojan", "tls": 0},
		{"type": "ss", "cipher": "aes-128-gcm", "plugin-opts": map[string]any{"skip-cert-verify": true}},
	} {
		if Check(codec.Node{Format: codec.ClashYAML, Config: config}) == nil {
			t.Errorf("unsafe config accepted: %v", config)
		}
	}
	if err := Check(codec.Node{Format: codec.ClashYAML, Config: map[string]any{"type": "vmess", "cipher": "AES-128-GCM", "alterId": 0}}); err != nil {
		t.Fatalf("uppercase AEAD VMess cipher rejected: %v", err)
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
