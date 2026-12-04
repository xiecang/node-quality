package codec

import "testing"

func TestValidateWireGuardDNS(t *testing.T) {
	valid := []struct {
		name string
		cfg  map[string]any
	}{
		{"disabled", map[string]any{"type": "wireguard", "remote-dns-resolve": false, "dns": []any{"https://[invalid"}}},
		{"empty_dns", map[string]any{"type": "wireguard", "remote-dns-resolve": true}},
		{"ipv4_bare", map[string]any{"type": "wireguard", "remote-dns-resolve": true, "dns": []any{"1.1.1.1", "8.8.8.8:53"}}},
		{"ipv6_bare", map[string]any{"type": "wireguard", "remote-dns-resolve": true, "dns": []any{"2606:4700:4700::1111", "[2606:4700:4700::1111]:53"}}},
		{"schemes", map[string]any{"type": "wireguard", "remote-dns-resolve": true, "dns": []string{
			"udp://1.1.1.1",
			"tcp://1.1.1.1:53",
			"tls://1.1.1.1",
			"https://dns.google/dns-query#DIRECT",
			"http://1.1.1.1/dns-query",
			"quic://dns.adguard.com",
			"system",
			"dhcp://system",
			"rcode://refused",
			"ts://tailscale-node",
			"et://easytier-node",
		}}},
		{"underscore_key_and_weak_int_bool", map[string]any{"type": "wireguard", "remote_dns_resolve": 1, "dns": []any{"1.1.1.1"}}},
	}
	for _, tc := range valid {
		t.Run("valid/"+tc.name, func(t *testing.T) {
			if err := validateWireGuardDNS(tc.cfg); err != nil {
				t.Fatalf("expected valid DNS config, got error: %v", err)
			}
		})
	}

	invalid := []struct {
		name string
		cfg  map[string]any
	}{
		{"malformed_url", map[string]any{"type": "wireguard", "remote-dns-resolve": true, "dns": []any{"https://[invalid"}}},
		{"unsupported_scheme", map[string]any{"type": "wireguard", "remote-dns-resolve": true, "dns": []any{"ftp://1.1.1.1"}}},
		{"bad_rcode", map[string]any{"type": "wireguard", "remote-dns-resolve": true, "dns": []any{"rcode://bogus"}}},
		{"empty_tailscale", map[string]any{"type": "wireguard", "remote-dns-resolve": true, "dns": []any{"ts://"}}},
		{"string_bool_rejected", map[string]any{"type": "wireguard", "remote-dns-resolve": "true", "dns": []any{"1.1.1.1"}}},
		{"non_slice_dns_rejected", map[string]any{"type": "wireguard", "remote-dns-resolve": true, "dns": "1.1.1.1"}},
		{"bool_dns_element_rejected", map[string]any{"type": "wireguard", "remote-dns-resolve": true, "dns": []any{true}}},
		{"bad_dns_element", map[string]any{"type": "wireguard", "remote-dns-resolve": true, "dns": []any{map[string]any{"bad": 1}}}},
	}
	for _, tc := range invalid {
		t.Run("invalid/"+tc.name, func(t *testing.T) {
			if err := validateWireGuardDNS(tc.cfg); err == nil {
				t.Fatalf("expected error for invalid DNS config %+v", tc.cfg)
			}
		})
	}
}
