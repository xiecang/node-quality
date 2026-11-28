package filter

import (
	"fmt"
	"strings"
	"sync"
	"testing"

	"github.com/xiecang/node-quality/v2/codec"
)

func TestExprSelectorNormalizedEnvAcrossFormats(t *testing.T) {
	clashSS, err := codec.NewNode(map[string]any{
		"name": "🇭🇰 香港 IEPL 01", "type": "ss", "server": "hk1.example.com", "port": 8443,
		"cipher": "2022-blake3-aes-128-gcm", "password": "secret", "udp": true,
		"plugin": "shadow-tls", "plugin-opts": map[string]any{"host": "cloudflare.com", "password": "p", "version": 3},
	}, codec.ClashYAML)
	if err != nil {
		t.Fatal(err)
	}
	singBoxSS, err := codec.NewNode(map[string]any{
		"tag": "🇯🇵 东京 BGP 02", "type": "shadowsocks", "server": "jp1.example.com", "server_port": 443,
		"method": "aes-128-gcm", "password": "secret", "network": "tcp",
	}, codec.SingBoxJSON)
	if err != nil {
		t.Fatal(err)
	}
	vlessWS, err := codec.NewNode(map[string]any{
		"name": "🇺🇸 美国 01", "type": "vless", "server": "us1.example.com", "port": 2053,
		"uuid": "00000000-0000-4000-8000-000000000001", "tls": true, "udp": true,
		"network": "ws", "ws-opts": map[string]any{"path": "/ws", "v2ray-http-upgrade": true},
	}, codec.ClashYAML)
	if err != nil {
		t.Fatal(err)
	}
	nodes := []codec.Node{clashSS, singBoxSS, vlessWS}

	cases := []struct {
		expr string
		want []bool
	}{
		{`type == "ss"`, []bool{true, true, false}},
		{`type == "ss" and tls and udp`, []bool{true, false, false}},
		{`type == "ss" and !udp`, []bool{false, true, false}},
		{`network == "httpupgrade" and port in 2000..3000`, []bool{false, false, true}},
		{`name matches "(?i)香港|美国" and server endsWith ".example.com"`, []bool{true, false, true}},
		{`type in ["vless", "trojan", "hysteria2"] and config["uuid"] != nil`, []bool{false, false, true}},
	}
	for _, tc := range cases {
		s, err := Compile(Options{Filter: tc.expr})
		if err != nil {
			t.Fatalf("Compile(%q) failed: %v", tc.expr, err)
		}
		got, err := s.Match(nodes)
		if err != nil {
			t.Fatalf("Match(%q) failed: %v", tc.expr, err)
		}
		for i := range tc.want {
			if got[i] != tc.want[i] {
				t.Fatalf("expr %q node[%d]: got %v, want %v", tc.expr, i, got, tc.want)
			}
		}
	}
}

func TestDisplayNamesRegexAndPruneCompletePaths(t *testing.T) {
	entry := codec.Node{Key: "entry", Name: "drop-entry", Config: map[string]any{"type": "http", "server": "a.invalid", "port": 80}}
	exit := codec.Node{Key: "exit", Name: "keep-exit", Dependencies: []string{"entry"}, Config: map[string]any{"type": "http", "server": "b.invalid", "port": 80}}
	chain := codec.Node{Key: "chain", Name: "keep-chain", Dependencies: []string{"exit"}, Config: map[string]any{"type": "http", "server": "c.invalid", "port": 80}}
	good := codec.Node{Key: "good", Name: "keep-good", Config: map[string]any{"type": "http", "server": "d.invalid", "port": 80}}

	s, err := Compile(Options{
		Filter: `raw_name matches "^keep-" && !(raw_name matches "blocked") && (!relay || name contains "keep")`,
	})
	if err != nil {
		t.Fatal(err)
	}
	pruned, err := s.Prune([]codec.Node{entry, exit, chain, good})
	if err != nil || len(pruned) != 1 || pruned[0].Key != "good" {
		t.Fatalf("expected Prune to drop dependants of rejected entry, got %+v err=%v", pruned, err)
	}

	// Display override applies to `name` while `raw_name` matches original Name.
	dispSelector, err := Compile(Options{
		Filter: `raw_name matches "^JP" and name startsWith "🇯🇵" and raw_name == "JP-raw"`,
	})
	if err != nil {
		t.Fatal(err)
	}
	n := codec.Node{Key: "k1", Name: "JP-raw", Config: map[string]any{"type": "vless", "server": "jp.invalid", "port": 443}}
	mask, err := dispSelector.MatchDisplay([]codec.Node{n}, map[string]string{"k1": "🇯🇵 东京 01"})
	if err != nil || !mask[0] {
		t.Fatalf("MatchDisplay failed: mask=%v err=%v", mask, err)
	}
	mask, err = dispSelector.MatchDisplay([]codec.Node{n}, map[string]string{"k1": "🇭🇰 香港 01"})
	if err != nil || mask[0] {
		t.Fatalf("MatchDisplay should reject mismatched display name: mask=%v err=%v", mask, err)
	}
}

func TestCompileRejectsNonBoolOversizedAndConcurrentExecution(t *testing.T) {
	for _, bad := range []string{
		`port + 1`,
		`name`,
		`unknown_field == "x"`,
		`name matches "["`,
		strings.Repeat("a", 4097),
	} {
		if _, err := Compile(Options{Filter: bad}); err == nil {
			t.Fatalf("expected invalid filter %q to fail compilation", bad)
		}
	}

	nodes := make([]codec.Node, 50000)
	for i := range nodes {
		nodes[i] = codec.Node{
			Key:    fmt.Sprint(i),
			Name:   fmt.Sprintf("香港 %05d", i),
			Format: codec.ClashYAML,
			Config: map[string]any{"type": "vless", "server": "edge.invalid", "port": 443, "tls": true, "network": "ws"},
		}
	}
	s, err := Compile(Options{Filter: `name contains "香港" and type == "vless" and tls and network == "ws"`})
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for g := 0; g < 4; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			mask, err := s.Match(nodes)
			if err != nil || len(mask) != len(nodes) || !mask[0] || !mask[len(mask)-1] {
				t.Errorf("concurrent 50k match failed: err=%v", err)
			}
		}()
	}
	wg.Wait()
}

func TestEnhancedEnvHelpersSafeFieldPathAndNeedsConfig(t *testing.T) {
	clashReality, err := codec.NewNode(map[string]any{
		"name": "🇭🇰 香港 IEPL 01", "type": "vless", "server": "hk1.example.com", "port": 443,
		"uuid": "00000000-0000-4000-8000-000000000001", "tls": true, "udp": true,
		"servername":   "cloudflare.com",
		"alpn":         []any{"h3", "h2"},
		"reality-opts": map[string]any{"public-key": "pub123", "short-id": "ab"},
		"ech-opts":     map[string]any{"enable": true},
		"network":      "ws",
		"ws-opts":      map[string]any{"path": "/ws-hk", "headers": map[string]any{"Host": "HK-CDN.example.com"}},
	}, codec.ClashYAML)
	if err != nil {
		t.Fatal(err)
	}
	sbTrojan, err := codec.NewNode(map[string]any{
		"tag": "🇯🇵 东京 倍率 2x", "type": "trojan", "server": "jp1.example.com", "server_port": 8443,
		"password": "secret",
		"tls": map[string]any{
			"enabled": true, "server_name": "jp.sni.example", "insecure": true,
			"alpn":    []any{"h2", "http/1.1"},
			"reality": map[string]any{"enabled": true, "public_key": "sbpub"},
		},
		"transport": map[string]any{"type": "grpc", "service_name": "jp-grpc", "host": "jp-host.example"},
	}, codec.SingBoxJSON)
	if err != nil {
		t.Fatal(err)
	}
	plainSS, err := codec.NewNode(map[string]any{
		"name": "🇸🇬 新加坡 SS", "type": "ss", "server": "sg1.example.com", "port": 8388,
		"cipher": "AEAD_CHACHA20_POLY1305", "password": "secret", "udp": true,
		"plugin": "obfs", "plugin-opts": map[string]any{"mode": "http", "host": "sg.obfs.example"},
	}, codec.ClashYAML)
	if err != nil {
		t.Fatal(err)
	}
	nodes := []codec.Node{clashReality, sbTrojan, plainSS}

	cases := []struct {
		expr        string
		want        []bool
		needsConfig bool
	}{
		{`has("香港|新加坡") and not has("倍率")`, []bool{true, false, true}, false},
		{`has("^(🇭🇰|🇸🇬)") and not hidden and not relay`, []bool{true, false, true}, false},
		{`reality`, []bool{true, true, false}, true},
		{`ech`, []bool{true, false, false}, true},
		{`not insecure and tls`, []bool{true, false, false}, true},
		{`"h3" in alpn`, []bool{true, false, false}, true},
		{`"h2" in alpn`, []bool{true, true, false}, true},
		{`imatch(sni, "cloudflare")`, []bool{true, false, false}, true},
		{`imatch(host, "^hk-cdn")`, []bool{true, false, false}, true},
		{`path == "jp-grpc"`, []bool{false, true, false}, true},
		{`cipher == "chacha20-ietf-poly1305" and plugin == "obfs"`, []bool{false, false, true}, true},
		{`field("ws-opts.headers.Host") == "HK-CDN.example.com"`, []bool{true, false, false}, true},
		{`field("alpn[-1]") == "h2"`, []bool{true, false, false}, true},
		{`field("alpn.length") == 2`, []bool{true, false, false}, true},
		{`field("missing.deep.path") == nil`, []bool{true, true, true}, true},
		{`hasField("reality-opts.public-key")`, []bool{true, false, false}, true},
		{`hasField("tls.reality.public_key")`, []bool{false, true, false}, true},
		{`not hasField("nonexistent.nested")`, []bool{true, true, true}, true},
		{`fieldMatch("ws-opts.headers.Host", "^hk-cdn")`, []bool{true, false, false}, true},
		{`fieldMatch("alpn", "^h3$")`, []bool{true, false, false}, true},
		{`fieldMatch("$", "cloudflare")`, []bool{true, false, false}, true},
		{`fieldMatch("$", "jp-grpc")`, []bool{false, true, false}, true},
		{`fieldMatch("plugin-opts", "^obfs\\.example|sg\\.obfs")`, []bool{false, false, true}, true},
	}

	for _, tc := range cases {
		s, err := Compile(Options{Filter: tc.expr})
		if err != nil {
			t.Fatalf("Compile(%q) failed: %v", tc.expr, err)
		}
		if s.NeedsConfig() != tc.needsConfig {
			t.Fatalf("expr %q NeedsConfig() = %v, want %v", tc.expr, s.NeedsConfig(), tc.needsConfig)
		}
		got, err := s.Match(nodes)
		if err != nil {
			t.Fatalf("Match(%q) failed: %v", tc.expr, err)
		}
		for i := range tc.want {
			if got[i] != tc.want[i] {
				t.Fatalf("expr %q node[%d]: got %v, want %v", tc.expr, i, got, tc.want)
			}
		}
	}

	// Name-only selector works safely even when Config is nil (as when SQLite skips config_json).
	nameOnlySel, err := Compile(Options{Filter: `has("香港")`})
	if err != nil || nameOnlySel.NeedsConfig() {
		t.Fatalf("expected name-only selector with NeedsConfig=false, err=%v", err)
	}
	mask, err := nameOnlySel.Match([]codec.Node{{Key: "k1", Name: "🇭🇰 香港 01"}, {Key: "k2", Name: "🇯🇵 东京 01"}})
	if err != nil || !mask[0] || mask[1] {
		t.Fatalf("name-only nil Config match failed: mask=%v err=%v", mask, err)
	}

	// PruneDisplay keeps raw_name while evaluating `name` against display overrides.
	entry := codec.Node{Key: "e1", Name: "raw-jp", Config: map[string]any{"type": "http", "server": "a.invalid", "port": 80}}
	child := codec.Node{Key: "c1", Name: "raw-hk", Dependencies: []string{"e1"}, Config: map[string]any{"type": "http", "server": "b.invalid", "port": 80}}
	keepSel, err := Compile(Options{Filter: `has("🇯🇵") and imatch(raw_name, "^raw-") or has("🇭🇰")`})
	if err != nil {
		t.Fatal(err)
	}
	kept, err := keepSel.PruneDisplay([]codec.Node{entry, child}, map[string]string{"e1": "🇯🇵 raw-jp", "c1": "🇭🇰 raw-hk"})
	if err != nil || len(kept) != 2 {
		t.Fatalf("PruneDisplay expected both nodes kept, got %d err=%v", len(kept), err)
	}
	dropEntrySel, err := Compile(Options{Filter: `not has("🇯🇵")`})
	if err != nil {
		t.Fatal(err)
	}
	pruned, err := dropEntrySel.PruneDisplay([]codec.Node{entry, child}, map[string]string{"e1": "🇯🇵 raw-jp", "c1": "🇭🇰 raw-hk"})
	if err != nil || len(pruned) != 0 {
		t.Fatalf("PruneDisplay expected dependent child dropped with entry, got %d err=%v", len(pruned), err)
	}

	// Compile-time rejection of invalid regex / path literals and bad arity/types.
	for _, bad := range []string{
		`has("[")`,
		`has(123)`,
		`has("a", "b")`,
		`imatch(name, "[")`,
		`field("a[bad]") == nil`,
		`hasField("a..b")`,
		`fieldMatch("ws-opts[", "x")`,
		`fieldMatch("ws-opts", "[")`,
	} {
		if _, err := Compile(Options{Filter: bad}); err == nil {
			t.Fatalf("expected invalid filter %q to fail compile-time validation", bad)
		}
	}

	// Verify slice-of-maps fan-out, quoted path keys, and dynamic argument fallbacks.
	wgNode, err := codec.NewNode(map[string]any{
		"name": "wg-vless-mix", "type": "wireguard", "private-key": "priv", "ip": "10.0.0.2/32",
		"peers": []any{
			map[string]any{"server": "198.51.100.1", "port": 51820, "public-key": "pub1"},
			map[string]any{"server": "203.0.113.9", "port": 51820, "public-key": "pub2"},
		},
		"headers": map[string]any{"User-Agent": "CustomBot/2.0"},
	}, codec.ClashYAML)
	if err != nil {
		t.Fatal(err)
	}
	edgeCases := []struct {
		expr        string
		want        bool
		needsConfig bool
	}{
		{`fieldMatch("peers.server", "203\\.0\\.113\\.9")`, true, true},
		{`hasField("peers.public-key")`, true, true},
		{`field("headers[\"User-Agent\"]") == "CustomBot/2.0"`, true, true},
		{`has(type)`, false, true},              // dynamic arg referencing `type` forces NeedsConfig=true
		{`imatch(name, raw_name)`, true, false}, // dynamic arg referencing only name/raw_name keeps NeedsConfig=false
		{`fieldMatch(type == "wireguard" ? "peers.server" : "server", "198\\.51")`, true, true},
	}
	for _, tc := range edgeCases {
		sel, err := Compile(Options{Filter: tc.expr})
		if err != nil {
			t.Fatalf("Compile(%q) failed: %v", tc.expr, err)
		}
		if sel.NeedsConfig() != tc.needsConfig {
			t.Fatalf("expr %q NeedsConfig()=%v want %v", tc.expr, sel.NeedsConfig(), tc.needsConfig)
		}
		got, err := sel.Match([]codec.Node{wgNode})
		if err != nil || got[0] != tc.want {
			t.Fatalf("expr %q got=%v want=%v err=%v", tc.expr, got, tc.want, err)
		}
	}
}
