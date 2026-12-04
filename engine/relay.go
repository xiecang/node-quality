package engine

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/xiecang/node-quality/v2/codec"
)

var mihomoAllowedTypes = map[string]bool{
	"ss":          true,
	"ssr":         true,
	"vmess":       true,
	"vless":       true,
	"trojan":      true,
	"hysteria":    true,
	"hysteria2":   true,
	"hy2":         true,
	"tuic":        true,
	"wireguard":   true,
	"socks5":      true,
	"http":        true,
	"snell":       true,
	"mieru":       true,
	"anytls":      true,
	"direct":      true,
	"ssh":         true,
	"sudoku":      true,
	"masque":      true,
	"trusttunnel": true,
}

func hasNonEmptyConfigValue(config map[string]any, key string) bool {
	v, ok := config[key]
	if !ok || v == nil {
		return false
	}
	switch val := v.(type) {
	case string:
		return strings.TrimSpace(val) != ""
	case int:
		return val != 0
	case int64:
		return val != 0
	case float64:
		return val != 0
	case []any:
		return len(val) > 0
	case []string:
		return len(val) > 0
	default:
		return true
	}
}

func validateMihomoConfig(config map[string]any) error {
	kind, _ := config["type"].(string)
	kind = strings.ToLower(strings.TrimSpace(kind))
	if !mihomoAllowedTypes[kind] {
		return errDisabledCapability
	}
	if hasNonEmptyConfigValue(config, "interface-name") || hasNonEmptyConfigValue(config, "routing-mark") {
		return errDisabledCapability
	}
	delete(config, "interface-name")
	delete(config, "routing-mark")
	if hasNonEmptyConfigValue(config, "ca") || hasNonEmptyConfigValue(config, "certificate") {
		return errDisabledCapability
	}
	delete(config, "ca")
	delete(config, "certificate")
	if hasNonEmptyConfigValue(config, "private-key") {
		if kind != "wireguard" && kind != "masque" && kind != "ssh" {
			return errDisabledCapability
		}
		if kind == "ssh" {
			pk, ok := config["private-key"].(string)
			if !ok || !strings.Contains(pk, "PRIVATE KEY") {
				return errDisabledCapability
			}
		}
	}
	if kind == "vless" || kind == "vmess" || kind == "trojan" {
		network, _ := config["network"].(string)
		if strings.EqualFold(strings.TrimSpace(network), "ws") {
			if ro, ok := config["reality-opts"].(map[string]any); ok && hasNonEmptyConfigValue(ro, "public-key") {
				// Mihomo v1.19.x WebSocket transport for vless/vmess/trojan ignores reality-opts
				// and dials plain TLS against the decoy host instead of performing a REALITY handshake.
				return fmt.Errorf("%s websocket transport with reality-opts cannot be represented in mihomo", kind)
			}
		}
	}
	return nil
}

// RelayCapabilities reports static TCP/UDP relay capabilities for node without
// instantiating runtime proxy adapters or background goroutines.
func RelayCapabilities(node codec.Node) RelayInfo {
	if strings.EqualFold(node.Protocol(), "naive") {
		quic, _ := node.Config["quic"].(bool)
		return RelayInfo{RequiresUDP: quic}
	}
	config, err := codec.ClashConfig(node)
	if err != nil {
		return RelayInfo{}
	}
	kind, _ := config["type"].(string)
	kind = strings.ToLower(strings.TrimSpace(kind))
	if kind == "" {
		return RelayInfo{}
	}
	return RelayInfo{
		SupportsTCP: kind != "http",
		SupportsUDP: clashSupportsUDP(kind, config),
		RequiresUDP: clashRequiresUDP(kind, config),
	}
}

func clashSupportsUDP(kind string, config map[string]any) bool {
	if validateMihomoConfig(config) != nil {
		return false
	}
	var baseUDP bool
	switch kind {
	case "hysteria", "hysteria2", "hy2", "tuic", "direct", "sudoku":
		baseUDP = true
	case "http", "ssh":
		baseUDP = false
	case "snell":
		udp := configWeakBool(config, "udp")
		version, ok := configWeakInt(config, "version")
		if !ok || version == 0 {
			// Mirrors mihomo/transport/snell.DefaultSnellVersion (Version1).
			version = 1
		}
		switch version {
		case 1, 2:
			// Mihomo rejects snell v1/v2 with udp: true before constructing the proxy or smux wrapper.
			if udp {
				return false
			}
			baseUDP = false
		case 3, 4, 5, 6:
			baseUDP = udp
		default:
			return false
		}
	case "masque":
		// Mihomo v1.19.34 NewMasque forces udp=false in L4 proxy mode ("h3-l4proxy").
		if network, _ := config["network"].(string); network == "h3-l4proxy" {
			baseUDP = false
		} else {
			baseUDP = configWeakBool(config, "udp")
		}
	case "ss", "ssr", "vmess", "vless", "trojan", "wireguard", "socks5", "mieru", "anytls", "trusttunnel":
		baseUDP = configWeakBool(config, "udp")
	default:
		return false
	}
	if smux, ok := config["smux"].(map[string]any); ok && configWeakBool(smux, "enabled") {
		if !configWeakBool(smux, "only-tcp", "only_tcp") {
			return true
		}
	}
	return baseUDP
}

func clashRequiresUDP(kind string, config map[string]any) bool {
	switch kind {
	case "hysteria", "hysteria2", "hy2", "tuic", "wireguard", "shadowquic":
		return true
	case "masque":
		network, _ := config["network"].(string)
		return strings.ToLower(strings.TrimSpace(network)) != "h2"
	case "mieru":
		transport, _ := config["transport"].(string)
		if strings.EqualFold(strings.TrimSpace(transport), "udp") {
			return true
		}
	case "trusttunnel":
		if quic, _ := config["quic"].(bool); quic {
			return true
		}
	case "ss", "shadowsocks":
		plugin, _ := config["plugin"].(string)
		if strings.EqualFold(strings.TrimSpace(plugin), "kcptun") {
			return true
		}
	}
	network, _ := config["network"].(string)
	switch strings.ToLower(strings.TrimSpace(network)) {
	case "quic", "kcp":
		return true
	}
	return false
}

// configWeakBool mirrors Mihomo's structure.Decoder.decodeBool (bool and integer types only).
func configWeakBool(config map[string]any, keys ...string) bool {
	for _, key := range keys {
		raw, ok := config[key]
		if !ok || raw == nil {
			continue
		}
		switch v := raw.(type) {
		case bool:
			return v
		case int:
			return v != 0
		case int64:
			return v != 0
		case int32:
			return v != 0
		case int16:
			return v != 0
		case int8:
			return v != 0
		case uint:
			return v != 0
		case uint64:
			return v != 0
		case uint32:
			return v != 0
		case uint16:
			return v != 0
		case uint8:
			return v != 0
		}
	}
	return false
}

func configWeakInt(config map[string]any, key string) (int, bool) {
	raw, ok := config[key]
	if !ok || raw == nil {
		return 0, false
	}
	switch v := raw.(type) {
	case int:
		return v, true
	case int64:
		return int(v), true
	case int32:
		return int(v), true
	case uint:
		return int(v), true
	case uint64:
		return int(v), true
	case float64:
		return int(v), true
	case string:
		n, err := strconv.Atoi(strings.TrimSpace(v))
		return n, err == nil
	default:
		return 0, false
	}
}
