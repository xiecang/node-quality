package codec

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

func Decode(content []byte) (DecodeResult, error) {
	result, err := DecodeUnresolved(content)
	if err != nil {
		return result, err
	}
	if err := ResolveDependencies(result.Nodes); err != nil {
		return result, err
	}
	seen := make(map[string]bool, len(result.Nodes))
	unique := result.Nodes[:0]
	for _, n := range result.Nodes {
		if !seen[n.Key] {
			unique = append(unique, n)
			seen[n.Key] = true
		}
	}
	result.Nodes = unique
	return result, nil
}

func DecodeUnresolved(content []byte) (DecodeResult, error) {
	result := DecodeResult{SchemaVersion: SchemaVersion, Nodes: []Node{}}
	if len(content) > MaxSourceBytes {
		return result, fmt.Errorf("source exceeds %d bytes", MaxSourceBytes)
	}
	content = bytes.TrimSpace(content)
	if len(content) == 0 {
		return result, errors.New("empty node source")
	}
	var document map[string]any
	var configs []map[string]any
	format := ClashYAML
	if json.Unmarshal(content, &document) == nil && (document["outbounds"] != nil || document["endpoints"] != nil) {
		format = SingBoxJSON
		for _, field := range []string{"outbounds", "endpoints"} {
			list, _ := document[field].([]any)
			for _, raw := range list {
				config, ok := raw.(map[string]any)
				if !ok {
					return result, fmt.Errorf("invalid %s entry", field)
				}
				typeName, _ := config["type"].(string)
				if typeName == "selector" || typeName == "urltest" || typeName == "block" || typeName == "dns" {
					continue
				}
				configs = append(configs, config)
			}
		}
	} else {
		var source struct {
			Proxies       []map[string]any `yaml:"proxies"`
			LegacyProxies []map[string]any `yaml:"Proxy"`
			Providers     map[string]struct {
				URL string `yaml:"url"`
			} `yaml:"proxy-providers"`
		}
		if yaml.Unmarshal(content, &source) == nil && (source.Proxies != nil || source.LegacyProxies != nil || source.Providers != nil) {
			configs = source.Proxies
			if configs == nil {
				configs = source.LegacyProxies
			}
			result.Providers = make(map[string]string, len(source.Providers))
			for name, p := range source.Providers {
				result.Providers[name] = p.URL
			}
		} else {
			text := string(content)
			if !strings.Contains(text, "://") {
				var err error
				for _, encoding := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
					var decoded []byte
					decoded, err = encoding.DecodeString(strings.Join(strings.Fields(text), ""))
					if err == nil {
						text = string(decoded)
						break
					}
				}
				if err != nil {
					return result, fmt.Errorf("unrecognized node source")
				}
			}
			for line := range strings.SplitSeq(text, "\n") {
				line = strings.TrimSpace(line)
				if line == "" || strings.HasPrefix(line, "#") {
					continue
				}
				config, err := DecodeURI(line)
				if err != nil {
					result.Diagnostics = append(result.Diagnostics, Diagnostic{Code: "unsupported_uri", Message: err.Error()})
					continue
				}
				configs = append(configs, config)
			}
		}
	}
	for _, config := range configs {
		node, err := NewNode(config, format)
		if err != nil {
			return result, err
		}
		result.Nodes = append(result.Nodes, node)
	}
	if len(result.Nodes) == 0 && len(result.Providers) == 0 {
		return result, errors.New("source contains no supported nodes")
	}
	return result, nil
}

func normalizePacketEncoding(config map[string]any) error {
	if config["type"] != "vmess" && config["type"] != "vless" {
		return nil
	}
	encoding := ""
	for _, key := range []string{"packet-encoding", "packet_encoding"} {
		if raw, exists := config[key]; exists {
			value, ok := raw.(string)
			if !ok {
				return fmt.Errorf("invalid packet encoding")
			}
			if encoding != "" && value != "" && encoding != value {
				return fmt.Errorf("conflicting packet encoding")
			}
			if value != "" {
				encoding = value
			}
		}
	}
	for _, alias := range []struct{ key, encoding string }{{"xudp", "xudp"}, {"packet-addr", "packetaddr"}} {
		if raw, exists := config[alias.key]; exists {
			enabled, ok := raw.(bool)
			if !ok {
				return fmt.Errorf("invalid %s flag", alias.key)
			}
			if enabled {
				if encoding != "" && encoding != alias.encoding {
					return fmt.Errorf("conflicting packet encoding")
				}
				encoding = alias.encoding
			}
			delete(config, alias.key)
		}
	}
	delete(config, "packet_encoding")
	if encoding != "" {
		config["packet-encoding"] = encoding
	}
	return nil
}

func validateWireGuardDNS(config map[string]any) error {
	if config["type"] != "wireguard" {
		return nil
	}
	remoteDNS, err := decodeWeakBoolField(config, "remote-dns-resolve", "remote_dns_resolve")
	if err != nil {
		return err
	}
	servers, err := decodeWeakStringSliceField(config, "dns")
	if err != nil {
		return err
	}
	if !remoteDNS || len(servers) == 0 {
		return nil
	}
	for idx, server := range servers {
		if err := validateClashNameServer(idx, server); err != nil {
			return fmt.Errorf("invalid WireGuard DNS: %w", err)
		}
	}
	return nil
}

// decodeWeakBoolField mirrors Mihomo's structure.Decoder.decodeBool (bool and integer types only).
func decodeWeakBoolField(config map[string]any, keys ...string) (bool, error) {
	for _, key := range keys {
		raw, ok := config[key]
		if !ok || raw == nil {
			continue
		}
		switch v := raw.(type) {
		case bool:
			return v, nil
		case int:
			return v != 0, nil
		case int64:
			return v != 0, nil
		case int32:
			return v != 0, nil
		case int16:
			return v != 0, nil
		case int8:
			return v != 0, nil
		case uint:
			return v != 0, nil
		case uint64:
			return v != 0, nil
		case uint32:
			return v != 0, nil
		case uint16:
			return v != 0, nil
		case uint8:
			return v != 0, nil
		default:
			return false, fmt.Errorf("'%s' expected type 'bool', got unconvertible type '%T'", key, raw)
		}
	}
	return false, nil
}

// decodeWeakStringSliceField mirrors Mihomo's structure.Decoder.decodeSlice + decodeString:
// requires a slice value and rejects non-convertible element types such as bool.
func decodeWeakStringSliceField(config map[string]any, key string) ([]string, error) {
	raw, ok := config[key]
	if !ok || raw == nil {
		return nil, nil
	}
	toString := func(v any) (string, error) {
		switch s := v.(type) {
		case nil:
			return "", nil
		case string:
			return s, nil
		case int:
			return strconv.Itoa(s), nil
		case int64:
			return strconv.FormatInt(s, 10), nil
		case int32:
			return strconv.FormatInt(int64(s), 10), nil
		case uint:
			return strconv.FormatUint(uint64(s), 10), nil
		case uint64:
			return strconv.FormatUint(s, 10), nil
		case uint32:
			return strconv.FormatUint(uint64(s), 10), nil
		case float64:
			return strconv.FormatFloat(s, 'f', -1, 64), nil
		default:
			return "", fmt.Errorf("invalid %s element of type %T", key, v)
		}
	}
	switch v := raw.(type) {
	case []string:
		return v, nil
	case []any:
		out := make([]string, 0, len(v))
		for _, item := range v {
			s, err := toString(item)
			if err != nil {
				return nil, err
			}
			out = append(out, s)
		}
		return out, nil
	default:
		return nil, fmt.Errorf("'%s' is not a slice", key)
	}
}

// validateClashNameServer mirrors Mihomo's config.parseNameServer validation
// without pulling in the full mihomo/config dependency graph.
func validateClashNameServer(idx int, server string) error {
	normalized := normalizeClashDNSServer(server)
	u, err := url.Parse(normalized)
	if err != nil {
		return fmt.Errorf("DNS NameServer[%d] format error: %s", idx, err.Error())
	}
	switch u.Scheme {
	case "udp", "tcp":
		_, err = hostWithDefaultPort(u.Host, "53")
	case "tls", "quic":
		_, err = hostWithDefaultPort(u.Host, "853")
	case "http":
		_, err = hostWithDefaultPort(u.Host, "80")
	case "https":
		_, err = hostWithDefaultPort(u.Host, "443")
	case "system", "dhcp":
	case "ts", "tailscale":
		if u.Host == "" {
			err = errors.New("missing Tailscale proxy name")
		}
	case "et", "easytier":
		if u.Host == "" {
			err = errors.New("missing EasyTier proxy name")
		}
	case "rcode":
		switch u.Host {
		case "success", "format_error", "server_failure", "name_error", "not_implemented", "refused":
		default:
			err = fmt.Errorf("unsupported RCode type: %s", u.Host)
		}
	default:
		return fmt.Errorf("DNS NameServer[%d] unsupport scheme: %s", idx, u.Scheme)
	}
	if err != nil {
		return fmt.Errorf("DNS NameServer[%d] format error: %s", idx, err.Error())
	}
	return nil
}

func normalizeClashDNSServer(server string) string {
	if server == "system" {
		return "system://"
	}
	if ip, err := netip.ParseAddr(server); err == nil {
		if ip.Is4() {
			return "udp://" + server
		}
		return "udp://[" + server + "]"
	}
	if strings.Contains(server, "://") {
		return server
	}
	return "udp://" + server
}

func hostWithDefaultPort(host, defPort string) (string, error) {
	hostname, port, err := net.SplitHostPort(host)
	if err != nil {
		if !strings.Contains(err.Error(), "missing port in address") {
			return "", err
		}
		host = host + ":" + defPort
		if hostname, port, err = net.SplitHostPort(host); err != nil {
			return "", err
		}
	}
	return net.JoinHostPort(hostname, port), nil
}

func emptyScalar(value any) bool {
	switch v := value.(type) {
	case nil:
		return true
	case string:
		return v == ""
	case bool:
		return !v
	case int:
		return v == 0
	case int64:
		return v == 0
	case int32:
		return v == 0
	case uint:
		return v == 0
	case uint64:
		return v == 0
	case uint32:
		return v == 0
	case float64:
		return v == 0
	}
	return false
}
