package codec

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"testing"
)

func TestDuplicateIndependentNamesAllowedAndAmbiguousDependencyRejected(t *testing.T) {
	independent := "proxies:\n" +
		"- {name: HK, type: http, server: a.invalid, port: 80}\n" +
		"- {name: HK, type: http, server: b.invalid, port: 81}\n"
	decoded, err := Decode([]byte(independent))
	if err != nil || len(decoded.Nodes) != 2 {
		t.Fatalf("duplicate independent node names should be allowed: nodes=%d err=%v", len(decoded.Nodes), err)
	}

	ambiguous := independent + "- {name: exit, type: http, server: c.invalid, port: 82, dialer-proxy: HK}\n"
	if _, err := Decode([]byte(ambiguous)); err == nil || !strings.Contains(err.Error(), "ambiguous") {
		t.Fatalf("expected ambiguous dependency error, got: %v", err)
	}
}

func TestDependencyClosureRejectsMissingUpstream(t *testing.T) {
	node := Node{
		Key:          strings.Repeat("a", 64),
		Name:         "exit",
		Format:       ClashYAML,
		Config:       map[string]any{"type": "http", "server": "exit.invalid", "port": 80},
		Dependencies: []string{strings.Repeat("b", 64)},
	}
	if _, err := DependencyClosure([]Node{node}, []Node{node}); err == nil || !strings.Contains(err.Error(), "missing dependency") {
		t.Fatalf("expected missing dependency error, got: %v", err)
	}
}

func TestRulesInvertRegexAndPortRanges(t *testing.T) {
	cases := []struct {
		rule string
		want map[string]any
	}{
		{
			rule: "GEOSITE,CN,DIRECT",
			want: map[string]any{"rule_set": []string{"geosite-cn"}, "action": "route", "outbound": "direct"},
		},
		{
			rule: "GEOSITE,!cn,PROXY",
			want: map[string]any{"rule_set": []string{"geosite-cn"}, "invert": true, "action": "route", "outbound": "PROXY"},
		},
		{
			rule: "GEOSITE,geolocation-!cn,PROXY",
			want: map[string]any{"rule_set": []string{"geosite-geolocation-!cn"}, "action": "route", "outbound": "PROXY"},
		},
		{
			rule: "GEOIP,!cn,PROXY,no-resolve",
			want: map[string]any{"rule_set": []string{"geoip-cn"}, "invert": true, "action": "route", "outbound": "PROXY"},
		},
		{
			rule: "DOMAIN-REGEX,^api\\..*\\.example\\.com$,PROXY",
			want: map[string]any{"domain_regex": []string{`^api\..*\.example\.com$`}, "action": "route", "outbound": "PROXY"},
		},
		{
			rule: "PROCESS-PATH-REGEX,(?i)telegram,PROXY",
			want: map[string]any{"process_path_regex": []string{"(?i)telegram"}, "action": "route", "outbound": "PROXY"},
		},
		{
			rule: "DST-PORT,80/443/8000-8080,DIRECT",
			want: map[string]any{"port": []int{80, 443}, "port_range": []string{"8000:8080"}, "action": "route", "outbound": "direct"},
		},
	}
	for _, tc := range cases {
		got, err := ConvertRule(tc.rule)
		if err != nil || !reflect.DeepEqual(got, tc.want) {
			t.Fatalf("ConvertRule(%q) = %#v, err=%v; want %#v", tc.rule, got, err, tc.want)
		}
	}
	for _, bad := range []string{
		"GEOSITE,!,DIRECT",
		"DOMAIN-REGEX,[,DIRECT",
		"PROCESS-PATH-REGEX,(unclosed,DIRECT",
		"DST-PORT,9000-8000,DIRECT",
		"DST-PORT,70000,DIRECT",
	} {
		if _, err := ConvertRule(bad); err == nil {
			t.Fatalf("expected invalid rule %q to fail", bad)
		}
	}
}

func TestModernSymmetricProtocolConversion(t *testing.T) {
	input := `proxies:
  - name: vless-ech-brutal
    type: vless
    server: edge.example.com
    port: 443
    uuid: 00000000-0000-4000-8000-000000000001
    tls: true
    servername: sni.example.com
    ech-opts:
      enable: true
      query-server-name: ech.example.com
    network: ws
    ws-opts:
      path: /up
      headers:
        Host: ws.example.com
      v2ray-http-upgrade: true
    smux:
      enabled: true
      protocol: h2mux
      max-streams: 16
      padding: true
      brutal-opts:
        enabled: true
        up: "50 Mbps"
        down: "200 Mbps"
  - name: trojan-h2
    type: trojan
    server: tj.example.com
    port: 443
    password: secret
    network: h2
    h2-opts:
      path: /grpc-web
      host: [tj.example.com]
  - name: tuic-hb
    type: tuic
    server: tuic.example.com
    port: 8443
    uuid: 00000000-0000-4000-8000-000000000002
    password: secret
    heartbeat-interval: 10000
  - name: hy2-salamander
    type: hysteria2
    server: hy2.example.com
    port: 443
    ports: "20000-30000"
    hop-interval: 30
    password: secret
    obfs: salamander
    obfs-password: obfs-secret
  - name: snell-v4
    type: snell
    server: snell.example.com
    port: 9443
    psk: snell-secret
    version: 4
    reuse: true
    obfs-opts:
      mode: tls
      host: bing.com
  - name: ssh-jump
    type: ssh
    server: ssh.example.com
    port: 22
    username: root
    password: ssh-password
    client-version: SSH-2.0-OpenSSH_9.0
  - name: ss-shadowtls
    type: ss
    server: stls.example.com
    port: 443
    cipher: 2022-blake3-aes-128-gcm
    password: AQEBAQEBAQEBAQEBAQEBAQ==
    tfo: true
    mptcp: true
    plugin: shadow-tls
    plugin-opts:
      host: cloudflare.com
      password: tls-password
      version: 3
`
	decoded, err := Decode([]byte(input))
	if err != nil {
		t.Fatalf("Decode ClashYAML failed: %v", err)
	}
	sbJSON, err := Encode(decoded.Nodes, SingBoxJSON)
	if err != nil {
		t.Fatalf("Encode SingBoxJSON failed: %v", err)
	}
	sbDecoded, err := Decode(sbJSON)
	if err != nil {
		t.Fatalf("Decode SingBoxJSON failed: %v", err)
	}
	// Check ShadowTLS attached tfo/mptcp to outer shadowtls helper, not inner shadowsocks.
	for _, n := range sbDecoded.Nodes {
		if n.Config["type"] == "shadowsocks" && (n.Config["tcp_fast_open"] == true || n.Config["tcp_multi_path"] == true) {
			t.Fatalf("tfo/mptcp leaked onto inner shadowsocks outbound: %v", n.Config)
		}
		if n.Config["type"] == "shadowtls" && (n.Config["tcp_fast_open"] != true || n.Config["tcp_multi_path"] != true) {
			t.Fatalf("tfo/mptcp missing on outer shadowtls outbound: %v", n.Config)
		}
	}

	clashProxies, err := EncodeClashProxies(sbDecoded.Nodes, DisplayNames(sbDecoded.Nodes))
	if err != nil {
		t.Fatalf("EncodeClashProxies reverse conversion failed: %v", err)
	}
	if len(clashProxies) != 7 {
		t.Fatalf("expected 7 folded Clash proxies, got %d", len(clashProxies))
	}
	byName := map[string]map[string]any{}
	for _, p := range clashProxies {
		byName[p["name"].(string)] = p
	}
	if hb, ok := byName["tuic-hb"]["heartbeat-interval"].(int); !ok || hb != 10000 {
		t.Fatalf("expected integer heartbeat-interval 10000, got %T %v", byName["tuic-hb"]["heartbeat-interval"], byName["tuic-hb"]["heartbeat-interval"])
	}
	if byName["ss-shadowtls"]["plugin"] != "shadow-tls" || byName["ss-shadowtls"]["tfo"] != true {
		t.Fatalf("expected folded shadow-tls with tfo=true, got %v", byName["ss-shadowtls"])
	}

	// Incomplete Hysteria2 obfs must fail explicitly rather than silently stripping obfs.
	badHy2, err := NewNode(map[string]any{
		"name": "bad-hy2", "type": "hysteria2", "server": "hy2.example.com", "port": 443,
		"password": "secret", "obfs": "salamander",
	}, ClashYAML)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := EncodeSingBoxNodes([]Node{badHy2}, nil); err == nil {
		t.Fatal("expected incomplete Hysteria2 obfs without obfs-password to fail")
	}
}

func TestLoaderPipeSourcesAndInlineLocalProviderBlocking(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "proxies: [{name: %s, type: http, server: %s.invalid, port: 80}]", r.URL.Path[1:], r.URL.Path[1:])
	}))
	defer srv.Close()

	var loaded []Node
	if err := LoadSource(context.Background(), srv.URL+"/a|"+srv.URL+"/b", srv.Client(), func(batch []Node) error {
		loaded = append(loaded, batch...)
		return nil
	}); err != nil {
		t.Fatalf("pipe multi-source failed: %v", err)
	}
	if len(loaded) != 2 || loaded[0].Name != "a" || loaded[1].Name != "b" {
		t.Fatalf("unexpected pipe nodes: %+v", loaded)
	}

	// Inline sources must never resolve local filesystem providers even in LoadSource.
	inlineEvil := "inline:proxies: [{name: ok, type: http, server: ok.invalid, port: 80}]\nproxy-providers: {p: {url: ./local.yaml}}"
	if err := LoadSource(context.Background(), inlineEvil, nil, func([]Node) error { return nil }); err == nil {
		t.Fatal("inline source allowed local file provider in strict LoadSource")
	}
	summary, err := LoadSourceDetailed(context.Background(), inlineEvil, nil, func([]Node) error { return nil })
	if err != nil || !summary.Partial {
		t.Fatalf("expected inline local file provider to be isolated as partial failure, summary=%+v err=%v", summary, err)
	}
	if _, err := LoadSourceDetailed(context.Background(), "inline:proxies: []", nil, func([]Node) error { return nil }); !errors.Is(err, ErrNoNodes) {
		t.Fatalf("expected ErrNoNodes, got %v", err)
	}
}

func TestNormalizedNodeAccessorsAndCompatibilityDetails(t *testing.T) {
	clashVLESS, err := NewNode(map[string]any{
		"name": "hk-reality", "type": "vless", "server": "hk.example.com", "port": 443,
		"uuid": "00000000-0000-4000-8000-000000000001", "tls": true, "servername": "sni.example.com",
		"alpn": []any{"h2", "http/1.1"}, "skip-cert-verify": true,
		"reality-opts": map[string]any{"public-key": "pub", "short-id": "ab"},
		"ech-opts":     map[string]any{"enable": true},
		"network":      "ws", "ws-opts": map[string]any{"path": "/ws-path", "headers": map[string]any{"Host": "cdn.example.com"}},
	}, ClashYAML)
	if err != nil {
		t.Fatal(err)
	}
	if clashVLESS.SNI() != "sni.example.com" || len(clashVLESS.ALPN()) != 2 || clashVLESS.ALPN()[0] != "h2" ||
		!clashVLESS.HasReality() || !clashVLESS.HasECH() || !clashVLESS.InsecureTLS() ||
		clashVLESS.TransportHost() != "cdn.example.com" || clashVLESS.TransportPath() != "/ws-path" {
		t.Fatalf("unexpected Clash accessors: sni=%q alpn=%v reality=%v ech=%v insecure=%v host=%q path=%q",
			clashVLESS.SNI(), clashVLESS.ALPN(), clashVLESS.HasReality(), clashVLESS.HasECH(), clashVLESS.InsecureTLS(),
			clashVLESS.TransportHost(), clashVLESS.TransportPath())
	}

	sbVLESS, err := NewNode(map[string]any{
		"tag": "sb-reality", "type": "vless", "server": "jp.example.com", "server_port": 443,
		"uuid": "00000000-0000-4000-8000-000000000001",
		"tls": map[string]any{
			"enabled": true, "server_name": "sb.example.com", "insecure": true, "alpn": []any{"h3"},
			"reality": map[string]any{"enabled": true, "public_key": "pub"},
			"ech":     map[string]any{"enabled": true},
		},
		"transport": map[string]any{"type": "grpc", "service_name": "grpc-svc", "host": "grpc.example.com"},
	}, SingBoxJSON)
	if err != nil {
		t.Fatal(err)
	}
	if sbVLESS.SNI() != "sb.example.com" || len(sbVLESS.ALPN()) != 1 || sbVLESS.ALPN()[0] != "h3" ||
		!sbVLESS.HasReality() || !sbVLESS.HasECH() || !sbVLESS.InsecureTLS() ||
		sbVLESS.TransportHost() != "grpc.example.com" || sbVLESS.TransportPath() != "grpc-svc" {
		t.Fatalf("unexpected sing-box accessors: sni=%q alpn=%v reality=%v ech=%v insecure=%v host=%q path=%q",
			sbVLESS.SNI(), sbVLESS.ALPN(), sbVLESS.HasReality(), sbVLESS.HasECH(), sbVLESS.InsecureTLS(),
			sbVLESS.TransportHost(), sbVLESS.TransportPath())
	}

	// Legacy AEAD_* Shadowsocks cipher normalization.
	ssNode, err := NewNode(map[string]any{
		"name": "legacy-ss", "type": "ss", "server": "ss.example.com", "port": 8388,
		"cipher": "AEAD_CHACHA20_POLY1305", "password": "secret", "plugin": "obfs",
		"plugin-opts": map[string]any{"mode": "http", "host": "obfs.example.com"},
	}, ClashYAML)
	if err != nil {
		t.Fatal(err)
	}
	if ssNode.Cipher() != "chacha20-ietf-poly1305" || ssNode.Plugin() != "obfs" || ssNode.TransportHost() != "obfs.example.com" {
		t.Fatalf("unexpected normalized SS node: cipher=%q plugin=%q host=%q", ssNode.Cipher(), ssNode.Plugin(), ssNode.TransportHost())
	}
	ssAES, err := NewNode(map[string]any{
		"name": "legacy-ss-aes", "type": "ss", "server": "ss2.example.com", "port": 8388,
		"cipher": "AEAD_AES_256_GCM", "password": "secret",
	}, ClashYAML)
	if err != nil || ssAES.Cipher() != "aes-256-gcm" {
		t.Fatalf("expected aes-256-gcm, got %q err=%v", ssAES.Cipher(), err)
	}

	// Base64URI export roundtrips back via Decode.
	b64Out, err := Encode([]Node{ssAES}, Base64URI)
	if err != nil {
		t.Fatalf("Base64URI encode failed: %v", err)
	}
	decoded, err := Decode(b64Out)
	if err != nil || len(decoded.Nodes) != 1 || decoded.Nodes[0].Server() != "ss2.example.com" {
		t.Fatalf("Base64URI roundtrip failed: nodes=%+v err=%v", decoded.Nodes, err)
	}

	// Shadowrocket full-Base64 socks5 URI.
	socksCfg, err := DecodeURI("socks5://dXNlcjpwYXNzQDEuMi4zLjQ6MTA4MA#sr-socks")
	if err != nil {
		t.Fatalf("DecodeURI base64 socks5 failed: %v", err)
	}
	if socksCfg["server"] != "1.2.3.4" || fmt.Sprint(socksCfg["port"]) != "1080" || socksCfg["username"] != "user" || socksCfg["password"] != "pass" {
		t.Fatalf("unexpected decoded base64 socks5: %+v", socksCfg)
	}

	// Legacy Trojan ws=1&wspath=/chat query parameters.
	trojanCfg, err := DecodeURI("trojan://secret@tj.example.com:443?ws=1&wspath=%2Fchat&host=cdn.example.com&sni=tj.example.com#tj-ws")
	if err != nil {
		t.Fatalf("DecodeURI legacy trojan ws failed: %v", err)
	}
	if trojanCfg["network"] != "ws" {
		t.Fatalf("expected network=ws, got %+v", trojanCfg)
	}
	wsOpts, _ := trojanCfg["ws-opts"].(map[string]any)
	if wsOpts["path"] != "/chat" {
		t.Fatalf("expected ws path /chat, got %+v", wsOpts)
	}

	// Hysteria2 URI bandwidth normalization (Mbps / MBps -> numeric Mbps).
	hy2Node, err := NewNode(map[string]any{
		"name": "hy2-bw", "type": "hysteria2", "server": "hy2.example.com", "port": 443,
		"password": "secret", "up": "10 MBps", "down": "200 Mbps",
	}, ClashYAML)
	if err != nil {
		t.Fatal(err)
	}
	hy2URI, err := Encode([]Node{hy2Node}, URI)
	if err != nil {
		t.Fatalf("Hysteria2 URI encode failed: %v", err)
	}
	if !strings.Contains(string(hy2URI), "up=80") || !strings.Contains(string(hy2URI), "down=200") {
		t.Fatalf("expected normalized Mbps in hy2 URI, got %s", hy2URI)
	}

	// Shadowrocket full-Base64 https URI with remarks + Hysteria v1 Mbps normalization + Trojan conflict rejection.
	httpsCfg, err := DecodeURI("https://dXNlcjpwYXNzQDEuMi4zLjQ6NDQz?remarks=SR-HTTPS")
	if err != nil {
		t.Fatalf("DecodeURI base64 https failed: %v", err)
	}
	if httpsCfg["server"] != "1.2.3.4" || fmt.Sprint(httpsCfg["port"]) != "443" || httpsCfg["tls"] != true || httpsCfg["name"] != "SR-HTTPS" {
		t.Fatalf("unexpected decoded base64 https: %+v", httpsCfg)
	}
	if _, err := DecodeURI("trojan://secret@tj.example.com:443?ws=1&type=grpc#conflict"); err == nil {
		t.Fatal("expected conflicting ws=1 and type=grpc Trojan URI to fail")
	}
	hy1Node, err := NewNode(map[string]any{
		"name": "hy1-bw", "type": "hysteria", "server": "hy1.example.com", "port": 443,
		"auth-str": "secret", "up": "10 MBps", "down": "1 Gbps",
	}, ClashYAML)
	if err != nil {
		t.Fatal(err)
	}
	hy1URI, err := Encode([]Node{hy1Node}, URI)
	if err != nil {
		t.Fatalf("Hysteria v1 URI encode failed: %v", err)
	}
	if !strings.Contains(string(hy1URI), "up=80") || !strings.Contains(string(hy1URI), "down=1000") {
		t.Fatalf("expected normalized Mbps in hy1 URI, got %s", hy1URI)
	}
}

func TestLoadLargeYAMLChunkedPlainScalarBracketsAndQuotes(t *testing.T) {
	var b strings.Builder
	b.WriteString("proxies:\n")
	// Pad beyond the 256 KiB chunked YAML fast-path threshold, including unquoted
	// brackets and apostrophes inside plain scalar fields (real-world password/name values).
	for i := 0; i < 1800; i++ {
		if i == 5 {
			b.WriteString("  - name: Bob's [US] Node\n")
			b.WriteString("    type: trojan\n")
			b.WriteString("    server: 192.0.2.5\n")
			b.WriteString("    port: 443\n")
			b.WriteString("    password: pH[]S[Bh:_:D6T4k\n")
			continue
		}
		fmt.Fprintf(&b, "  - name: node-%04d [tag]\n    type: trojan\n    server: 192.0.2.%d\n    port: %d\n    password: secret-%d\n", i, (i%250)+1, 1000+i, i)
	}
	tmp := t.TempDir() + "/large.yaml"
	if err := os.WriteFile(tmp, []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	var got []Node
	summary, err := LoadSourceRequestDetailed(context.Background(), SourceRequest{Source: tmp, AllowLocalFiles: true}, nil, func(batch []Node) error {
		got = append(got, batch...)
		return nil
	})
	if err != nil {
		t.Fatalf("LoadSourceRequestDetailed failed on valid large YAML with plain-scalar brackets: %v", err)
	}
	if summary.Supported != 1800 || len(got) != 1800 {
		t.Fatalf("got %d nodes (supported=%d), want 1800", len(got), summary.Supported)
	}
	if got[5].Config["password"] != "pH[]S[Bh:_:D6T4k" || got[5].Name != "Bob's [US] Node" {
		t.Fatalf("unexpected decoded plain-scalar node: %+v", got[5])
	}

	// Genuinely invalid large YAML (unclosed flow mapping) must still fail via fallback.
	badTmp := t.TempDir() + "/bad-large.yaml"
	badContent := b.String() + "  - {name: broken, type: trojan\n"
	if err := os.WriteFile(badTmp, []byte(badContent), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadSourceRequestDetailed(context.Background(), SourceRequest{Source: badTmp, AllowLocalFiles: true}, nil, func([]Node) error { return nil }); err == nil {
		t.Fatal("expected genuinely invalid large YAML to be rejected")
	}

	// Large flow-style Clash YAML with mid-word apostrophes inside flow mappings must
	// not swallow subsequent top-level sections (e.g. proxy-groups).
	var flowBuf strings.Builder
	flowBuf.WriteString("proxies:\n")
	for i := 0; i < 2400; i++ {
		if i == 10 {
			flowBuf.WriteString("  - {name: Bob's Flow Node, type: trojan, server: 192.0.2.10, port: 443, password: secret}\n")
			continue
		}
		fmt.Fprintf(&flowBuf, "  - {name: flow-%04d, type: trojan, server: 192.0.2.%d, port: %d, password: secret-%d}\n", i, (i%250)+1, 1000+i, i)
	}
	flowBuf.WriteString("proxy-groups:\n  - {name: Tom's Group, type: select, proxies: [DIRECT]}\n")
	flowTmp := t.TempDir() + "/large-flow.yaml"
	if err := os.WriteFile(flowTmp, []byte(flowBuf.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	var flowGot []Node
	flowSummary, err := LoadSourceRequestDetailed(context.Background(), SourceRequest{Source: flowTmp, AllowLocalFiles: true}, nil, func(batch []Node) error {
		flowGot = append(flowGot, batch...)
		return nil
	})
	if err != nil || flowSummary.Supported != 2400 || len(flowGot) != 2400 {
		t.Fatalf("large flow YAML with apostrophes failed: got=%d supported=%d err=%v", len(flowGot), flowSummary.Supported, err)
	}
	if flowGot[10].Name != "Bob's Flow Node" {
		t.Fatalf("unexpected flow apostrophe node name: %q", flowGot[10].Name)
	}
}

func TestXHTTPAndRealWorldURIDecoding(t *testing.T) {
	// 1. VLESS + XHTTP + REALITY with x_padding_bytes matching extra.xPaddingBytes + spx hint.
	xhttpWithSPX := "vless://d3590c89-4b84-403c-ac19-d988a4f1fd2e@c.example.invalid:30003?encryption=none&extra=%7B%22scMaxEachPostBytes%22%3A%221000000%22%2C%22scMinPostsIntervalMs%22%3A%2230%22%2C%22xPaddingBytes%22%3A%22100-1000%22%7D&fp=chrome&host=&mode=auto&path=%2F&pbk=0ePdXIJvF6uy0-ZcJ9gGGE8eJ_ivTzfFHeuT7Jkd-WY&security=reality&sid=de02&sni=www.mysql.com&spx=%2FOeLdYJkIiKjVFze&type=xhttp&x_padding_bytes=100-1000#wu-8f49uvltta"
	// Strict DecodeURI must still reject unapplied spx.
	if _, err := DecodeURI(xhttpWithSPX); err == nil {
		t.Fatal("expected strict DecodeURI to reject spx")
	}
	// DecodeSourceURI strips spx and accepts matching x_padding_bytes cleanly.
	cfg, stripped, err := DecodeSourceURI(xhttpWithSPX)
	if err != nil || !stripped {
		t.Fatalf("DecodeSourceURI(xhttp+spx) failed: stripped=%v err=%v", stripped, err)
	}
	opts, _ := cfg["xhttp-opts"].(map[string]any)
	if opts["x-padding-bytes"] != "100-1000" || opts["sc-max-each-post-bytes"] != "1000000" || opts["sc-min-posts-interval-ms"] != "30" || opts["mode"] != "auto" {
		t.Fatalf("unexpected xhttp-opts: %+v", opts)
	}

	// Conflicting x_padding_bytes vs extra.xPaddingBytes must be rejected.
	conflictURI := "vless://d3590c89-4b84-403c-ac19-d988a4f1fd2e@c.example.invalid:30003?encryption=none&extra=%7B%22xPaddingBytes%22%3A%22100-200%22%7D&security=tls&sni=example.invalid&type=xhttp&x_padding_bytes=300-400#conflict"
	if _, err := DecodeURI(conflictURI); err == nil {
		t.Fatal("expected conflicting x_padding_bytes and extra.xPaddingBytes to fail")
	}
	// x_padding_bytes on non-xhttp transport must be rejected.
	if _, err := DecodeURI("vless://d3590c89-4b84-403c-ac19-d988a4f1fd2e@c.example.invalid:443?security=tls&type=ws&x_padding_bytes=100-1000#bad"); err == nil {
		t.Fatal("expected x_padding_bytes on ws transport to fail")
	}

	// 2. XHTTP uplink extra.headers round-trips losslessly via URI encode/decode.
	headersURI := "vless://3536e1fa-0850-44d1-b123-925ce12476cf@xhttp.example.invalid:443?encryption=none&security=tls&sni=xhttp.example.invalid&alpn=h2&type=xhttp&path=%2Fkavir&mode=stream-one&extra=%7B%22noGRPCHeader%22%3Atrue%2C%22xmux%22%3A%7B%22maxConcurrency%22%3A%226%22%2C%22hKeepAlivePeriod%22%3A12%7D%2C%22headers%22%3A%7B%22User-Agent%22%3A%22DemoUA%22%7D%7D#xhttp-hdr"
	hdrCfg, err := DecodeURI(headersURI)
	if err != nil {
		t.Fatalf("DecodeURI(xhttp headers) failed: %v", err)
	}
	hdrNode, err := NewNode(hdrCfg, ClashYAML)
	if err != nil {
		t.Fatalf("NewNode(xhttp headers) failed: %v", err)
	}
	reEncoded, err := Encode([]Node{hdrNode}, URI)
	if err != nil {
		t.Fatalf("Encode(xhttp headers) failed: %v", err)
	}
	reDecoded, err := Decode(reEncoded)
	if err != nil || len(reDecoded.Nodes) != 1 {
		t.Fatalf("xhttp headers URI roundtrip decode failed: err=%v nodes=%+v", err, reDecoded.Nodes)
	}
	wantOpts, _ := json.Marshal(hdrNode.Config["xhttp-opts"])
	gotOpts, _ := json.Marshal(reDecoded.Nodes[0].Config["xhttp-opts"])
	if !bytes.Equal(wantOpts, gotOpts) {
		t.Fatalf("xhttp headers URI roundtrip mismatch: got=%s want=%s", gotOpts, wantOpts)
	}

	// 3. Xray-only XHTTP client hints (scMaxConcurrentPosts) rejected in strict DecodeURI, stripped in DecodeSourceURI.
	xrayHintURI := "vless://fbd1bcab-3480-4344-b3da-ae42d728ef51@xhttp2.example.invalid:443?encryption=none&security=tls&sni=xhttp2.example.invalid&type=xhttp&path=%2F&mode=auto&extra=%7B%22scMaxEachPostBytes%22%3A1000000%2C%22scMaxConcurrentPosts%22%3A100%2C%22scMinPostsIntervalMs%22%3A30%2C%22xPaddingBytes%22%3A%22100-1000%22%2C%22noGRPCHeader%22%3Afalse%7D#xhttp-hint"
	if _, err := DecodeURI(xrayHintURI); err == nil {
		t.Fatal("expected strict DecodeURI to reject scMaxConcurrentPosts")
	}
	if cfg, stripped, err := DecodeSourceURI(xrayHintURI); err != nil || !stripped {
		t.Fatalf("DecodeSourceURI(scMaxConcurrentPosts) failed: stripped=%v err=%v cfg=%+v", stripped, err, cfg)
	}

	// 4. AnyTLS default security=tls&type=tcp accepted; invalid values rejected.
	anytlsCfg, err := DecodeURI("anytls://secret123@anytls.example.invalid:443?security=tls&sni=docs.microsoft.com&fp=chrome&type=tcp#anytls-default")
	if err != nil || anytlsCfg["type"] != "anytls" || anytlsCfg["sni"] != "docs.microsoft.com" {
		t.Fatalf("DecodeURI(anytls default security/type) failed: cfg=%+v err=%v", anytlsCfg, err)
	}
	if _, err := DecodeURI("anytls://secret123@anytls.example.invalid:443?security=none#bad-sec"); err == nil {
		t.Fatal("expected anytls security=none to fail")
	}
	if _, err := DecodeURI("anytls://secret123@anytls.example.invalid:443?type=ws#bad-type"); err == nil {
		t.Fatal("expected anytls type=ws to fail")
	}

	// 5. gRPC empty authority= accepted strictly; non-empty authority rejected strictly and stripped in DecodeSourceURI.
	grpcEmptyAuth := "vless://5e243126-4a2a-84b6-782a-73b14797fb5f@grpc.example.invalid:8443?encryption=none&security=reality&sni=download.nvidia.com&fp=chrome&pbk=D2SXHZRRYM0WcFChGWd57XB-U73aIsGfMpe2-Gq5XSs&type=grpc&authority=&serviceName=TunService#grpc-empty-auth"
	if _, err := DecodeURI(grpcEmptyAuth); err != nil {
		t.Fatalf("DecodeURI(grpc empty authority) failed: %v", err)
	}
	grpcNonEmptyAuth := "vless://5e243126-4a2a-84b6-782a-73b14797fb5f@grpc.example.invalid:8443?encryption=none&security=tls&sni=grpc.example.invalid&type=grpc&authority=custom.auth&serviceName=TunService#grpc-auth"
	if _, err := DecodeURI(grpcNonEmptyAuth); err == nil {
		t.Fatal("expected strict DecodeURI to reject non-empty gRPC authority")
	}
	if _, stripped, err := DecodeSourceURI(grpcNonEmptyAuth); err != nil || !stripped {
		t.Fatalf("DecodeSourceURI(grpc non-empty authority) failed: stripped=%v err=%v", stripped, err)
	}
}

func TestSanitizeHTTPAndHysteria2Fields(t *testing.T) {
	httpNode, err := NewNode(map[string]any{
		"name": "http-bad-udp", "type": "http", "server": "proxy.example.invalid", "port": 8080, "udp": true,
	}, ClashYAML)
	if err != nil {
		t.Fatal(err)
	}
	clashHTTP, err := ClashConfig(httpNode)
	if err != nil {
		t.Fatal(err)
	}
	if _, exists := clashHTTP["udp"]; exists {
		t.Fatalf("expected http proxy udp flag stripped, got %+v", clashHTTP)
	}

	hy2Noisy, err := NewNode(map[string]any{
		"name": "hy2-noisy", "type": "hysteria2", "server": "hy2.example.invalid", "port": 443,
		"password": "secret", "obfs": "gecko", "up": "", "down": "", "fingerprint": "",
	}, ClashYAML)
	if err != nil {
		t.Fatal(err)
	}
	clashHy2, err := ClashConfig(hy2Noisy)
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"obfs", "obfs-password", "up", "down", "fingerprint"} {
		if _, exists := clashHy2[key]; exists {
			t.Fatalf("expected hysteria2 field %q stripped, got %+v", key, clashHy2)
		}
	}
	sbOut, _, err := EncodeSingBoxNodes([]Node{hy2Noisy}, nil)
	if err != nil || len(sbOut) != 1 {
		t.Fatalf("EncodeSingBoxNodes(hy2-noisy) failed: err=%v out=%+v", err, sbOut)
	}
	if _, exists := sbOut[0]["obfs"]; exists {
		t.Fatalf("expected non-salamander passwordless obfs omitted in sing-box, got %+v", sbOut[0])
	}

	hy2Unsupported, err := NewNode(map[string]any{
		"name": "hy2-bad-obfs", "type": "hysteria2", "server": "hy2.example.invalid", "port": 443,
		"password": "secret", "obfs": "gecko", "obfs-password": "pw",
	}, ClashYAML)
	if err != nil {
		t.Fatal(err)
	}
	clashJunk, err := ClashConfig(hy2Unsupported)
	if err != nil {
		t.Fatalf("expected non-salamander obfs stripped cleanly in ClashConfig, got err=%v", err)
	}
	if _, exists := clashJunk["obfs"]; exists {
		t.Fatalf("expected non-salamander obfs stripped in ClashConfig, got %+v", clashJunk)
	}
	if _, exists := clashJunk["obfs-password"]; exists {
		t.Fatalf("expected non-salamander obfs-password stripped in ClashConfig, got %+v", clashJunk)
	}
	sbJunk, _, err := EncodeSingBoxNodes([]Node{hy2Unsupported}, nil)
	if err != nil || len(sbJunk) != 1 {
		t.Fatalf("expected non-salamander obfs stripped cleanly in EncodeSingBoxNodes, err=%v out=%+v", err, sbJunk)
	}
	if _, exists := sbJunk[0]["obfs"]; exists {
		t.Fatalf("expected non-salamander obfs omitted in sing-box, got %+v", sbJunk[0])
	}

	// JSON-roundtripped hysteria2 hop-interval/ports (float64) must normalize to plain decimal strings
	// so Mihomo's structure.decodeString does not format them as scientific notation ("3E+01").
	hy2Float, err := NewNode(map[string]any{
		"name": "hy2-hop-float", "type": "hysteria2", "server": "hy2.example.invalid", "port": 64442,
		"ports": float64(64442), "hop-interval": float64(30), "password": "secret",
		"obfs": "salamander", "obfs-password": "pw",
	}, ClashYAML)
	if err != nil {
		t.Fatal(err)
	}
	clashHop, err := ClashConfig(hy2Float)
	if err != nil {
		t.Fatal(err)
	}
	if clashHop["hop-interval"] != "30" {
		t.Fatalf("expected hop-interval normalized to string \"30\", got %#v", clashHop["hop-interval"])
	}
	if clashHop["ports"] != "64442" {
		t.Fatalf("expected numeric ports normalized to string \"64442\", got %#v", clashHop["ports"])
	}
}
