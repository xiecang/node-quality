package codec

import (
	"testing"
)

func TestNodeCanonicalIdentityDeduplication(t *testing.T) {
	base, err := NewNode(map[string]any{
		"name":     "IT-1",
		"type":     "ss",
		"server":   "202.50.253.72",
		"port":     19999,
		"cipher":   "aes-256-gcm",
		"password": "secret",
	}, ClashYAML)
	if err != nil {
		t.Fatalf("NewNode(base): %v", err)
	}
	if err := ValidateIdentity(base); err != nil {
		t.Fatalf("ValidateIdentity(base): %v", err)
	}

	variants := []struct {
		name string
		cfg  map[string]any
	}{
		{
			name: "string port",
			cfg: map[string]any{
				"name":     "IT-str-port",
				"type":     "ss",
				"server":   "202.50.253.72",
				"port":     "19999",
				"cipher":   "aes-256-gcm",
				"password": "secret",
			},
		},
		{
			name: "explicit false defaults",
			cfg: map[string]any{
				"name":             "IT-defaults",
				"type":             "ss",
				"server":           " 202.50.253.72 ",
				"port":             float64(19999),
				"cipher":           "AES-256-GCM",
				"password":         "secret",
				"tls":              false,
				"skip-cert-verify": false,
				"tfo":              false,
				"mptcp":            false,
				"udp":              false,
				"smux":             map[string]any{"enabled": false},
			},
		},
	}

	for _, tc := range variants {
		got, err := NewNode(tc.cfg, ClashYAML)
		if err != nil {
			t.Fatalf("NewNode(%s): %v", tc.name, err)
		}
		if err := ValidateIdentity(got); err != nil {
			t.Fatalf("ValidateIdentity(%s): %v", tc.name, err)
		}
		if got.Key != base.Key {
			t.Fatalf("%s key=%s want %s (config=%#v)", tc.name, got.Key, base.Key, got.Config)
		}
		if port, ok := got.Config["port"].(int); !ok || port != 19999 {
			t.Fatalf("%s port=%#v want int(19999)", tc.name, got.Config["port"])
		}
	}

	// UDP enabled on SS changes runtime behavior and must stay distinct from omitted udp.
	withUDP, err := NewNode(map[string]any{
		"name":     "IT-udp",
		"type":     "ss",
		"server":   "202.50.253.72",
		"port":     19999,
		"cipher":   "aes-256-gcm",
		"password": "secret",
		"udp":      true,
	}, ClashYAML)
	if err != nil {
		t.Fatalf("NewNode(withUDP): %v", err)
	}
	if withUDP.Key == base.Key {
		t.Fatalf("expected udp:true ss node to retain distinct identity")
	}

	// Hostname casing and bracketed IPv6 canonicalize cleanly.
	upperHost, err := NewNode(map[string]any{
		"name":   "h1",
		"type":   "http",
		"server": "Edge.Example.COM",
		"port":   "8080",
	}, ClashYAML)
	if err != nil {
		t.Fatalf("NewNode(upperHost): %v", err)
	}
	lowerHost, err := NewNode(map[string]any{
		"name":   "h2",
		"type":   "http",
		"server": "edge.example.com",
		"port":   8080,
	}, ClashYAML)
	if err != nil {
		t.Fatalf("NewNode(lowerHost): %v", err)
	}
	if upperHost.Key != lowerHost.Key {
		t.Fatalf("hostname case mismatch: %s != %s", upperHost.Key, lowerHost.Key)
	}

	// WireGuard preserves explicit udp:false because WireGuard defaults UDP on.
	wgOff, err := NewNode(map[string]any{
		"name":   "wg1",
		"type":   "wireguard",
		"server": "[2001:DB8::1]",
		"port":   "51820",
		"udp":    false,
	}, ClashYAML)
	if err != nil {
		t.Fatalf("NewNode(wgOff): %v", err)
	}
	if wgOff.Config["udp"] != false {
		t.Fatalf("wireguard explicit udp:false must be preserved, got %#v", wgOff.Config["udp"])
	}
	if wgOff.Config["server"] != "2001:db8::1" {
		t.Fatalf("ipv6 server=%q want 2001:db8::1", wgOff.Config["server"])
	}

	// Sing-box string server_port normalizes to int.
	sbStr, err := NewNode(map[string]any{
		"tag":         "sb1",
		"type":        "shadowsocks",
		"server":      "Example.COM",
		"server_port": "443",
		"method":      "aes-256-gcm",
		"password":    "pw",
	}, SingBoxJSON)
	if err != nil {
		t.Fatalf("NewNode(sbStr): %v", err)
	}
	sbInt, err := NewNode(map[string]any{
		"tag":         "sb2",
		"type":        "shadowsocks",
		"server":      "example.com",
		"server_port": 443,
		"method":      "aes-256-gcm",
		"password":    "pw",
	}, SingBoxJSON)
	if err != nil {
		t.Fatalf("NewNode(sbInt): %v", err)
	}
	if sbStr.Key != sbInt.Key {
		t.Fatalf("sing-box canonicalization mismatch: %s != %s", sbStr.Key, sbInt.Key)
	}

	// Pre-existing SQLite node keys hashed WITH explicit false defaults (e.g. skip-cert-verify: false)
	// must continue passing ValidateIdentity on upgrade, while tampered keys still fail.
	legacyCfg := map[string]any{
		"name":             "legacy-trojan",
		"type":             "trojan",
		"server":           "198.51.100.42",
		"port":             443,
		"password":         "pw",
		"skip-cert-verify": false,
		"tls":              false,
	}
	legacySum, err := identitySum(legacyCfg, ClashYAML, nil, false)
	if err != nil {
		t.Fatalf("legacy identitySum: %v", err)
	}
	legacyNode := Node{
		Key:    hexEncode(legacySum[:]),
		Name:   "legacy-trojan",
		Format: ClashYAML,
		Config: legacyCfg,
	}
	if err := ValidateIdentity(legacyNode); err != nil {
		t.Fatalf("ValidateIdentity rejected valid legacy persisted key: %v", err)
	}
	tampered := legacyNode
	tampered.Config = CloneMap(legacyCfg)
	tampered.Config["password"] = "tampered"
	if err := ValidateIdentity(tampered); err == nil {
		t.Fatal("ValidateIdentity accepted tampered legacy node")
	}

	// Mixed-case WireGuard preserves explicit udp:false in identity.
	wgMixedOn, err := NewNode(map[string]any{"name": "w1", "type": "WireGuard", "server": "198.51.100.50", "port": 51820}, ClashYAML)
	if err != nil {
		t.Fatal(err)
	}
	wgMixedOff, err := NewNode(map[string]any{"name": "w2", "type": "WireGuard", "server": "198.51.100.50", "port": 51820, "udp": false}, ClashYAML)
	if err != nil {
		t.Fatal(err)
	}
	if wgMixedOn.Key == wgMixedOff.Key {
		t.Fatal("mixed-case WireGuard with explicit udp:false must remain distinct from default udp:true")
	}
}

func hexEncode(b []byte) string {
	const digits = "0123456789abcdef"
	out := make([]byte, len(b)*2)
	for i, v := range b {
		out[i*2] = digits[v>>4]
		out[i*2+1] = digits[v&0x0f]
	}
	return string(out)
}
