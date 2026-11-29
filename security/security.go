package security

import (
	"errors"
	"strings"

	"github.com/xiecang/node-quality/v2/codec"
)

// Policy configures node transport security verification and normalization.
// The zero value is permissive; use DefaultPolicy() to enforce encrypted transports,
// required TLS on TLS-capable protocols, and strict TLS certificate verification, or
// UpgradePolicy() in measured ingestion pipelines to speculatively enable TLS on
// non-TLS inputs before probing.
type Policy struct {
	// RequireEncryption enforces authenticated transport encryption (rejecting plaintext HTTP,
	// unencrypted VLESS/SOCKS5, legacy Shadowsocks ciphers, and non-AEAD VMess).
	// When false, those protocols and ciphers are permitted.
	RequireEncryption bool
	// StrictTLS rejects (in Check) or rewrites to false (in Normalize) TLS certificate
	// verification bypass keys (skip-cert-verify, skip_cert_verify, insecure, allowInsecure).
	StrictTLS bool
	// ForceTLS requires TLS in Check on TLS-capable protocols (http, socks5, vless,
	// vmess, plus natively-TLS protocols).
	ForceTLS bool
	// UpgradeTLS causes Normalize to enable TLS on TLS-capable protocols (preserving
	// existing TLS/REALITY parameters) instead of discarding non-TLS inputs outright.
	// Use this only when downstream measurement probes and drops endpoints that do not
	// complete a valid TLS handshake; leave false for stateless/unmeasured conversion.
	UpgradeTLS bool
}

// DefaultPolicy returns the default encrypted security policy requiring transport
// encryption, TLS on TLS-capable protocols, and strict TLS certificate verification
// without speculatively upgrading unmeasured non-TLS inputs.
func DefaultPolicy() Policy {
	return Policy{
		RequireEncryption: true,
		StrictTLS:         true,
		ForceTLS:          true,
	}
}

// UpgradePolicy returns DefaultPolicy with UpgradeTLS enabled for measured ingestion
// pipelines that probe upgraded TLS endpoints and discard failures.
func UpgradePolicy() Policy {
	p := DefaultPolicy()
	p.UpgradeTLS = true
	return p
}

// Check validates a node against DefaultPolicy (strict encryption and TLS verification).
func Check(node codec.Node) error { return DefaultPolicy().Check(node) }

// CheckGraph validates the dependency DAG and every node against DefaultPolicy.
func CheckGraph(nodes []codec.Node) error { return DefaultPolicy().CheckGraph(nodes) }

// Normalize rewrites TLS verification bypasses to strict mode, recomputes node
// identities along dependency paths, and drops nodes failing DefaultPolicy.
func Normalize(nodes []codec.Node) ([]codec.Node, error) { return DefaultPolicy().Normalize(nodes) }

// NormalizeGraph returns normalized nodes conforming to DefaultPolicy alongside
// an oldKey -> newKey map (empty string for dropped nodes).
func NormalizeGraph(nodes []codec.Node) ([]codec.Node, map[string]string, error) {
	return DefaultPolicy().NormalizeGraph(nodes)
}

// Check validates a single node against p.
func (p Policy) Check(node codec.Node) error {
	if node.Config == nil {
		return errors.New("empty node configuration")
	}
	if p.StrictTLS && bypass(node.Config) {
		return errors.New("TLS certificate verification bypass")
	}
	if !p.RequireEncryption && !p.ForceTLS {
		return nil
	}
	c := node.Config
	kind := node.Protocol()
	tlsOn := isTLSEnabled(node)
	switch kind {
	case "trojan", "hysteria", "hysteria2", "hy2", "tuic", "anytls", "naive":
		if node.Format == codec.SingBoxJSON {
			if !tlsOn {
				return errors.New("TLS required")
			}
		} else if c["tls"] != nil && c["tls"] != true {
			return errors.New("TLS required")
		}
	case "http", "vless", "socks5", "socks":
		if !tlsOn {
			return errors.New("TLS required")
		}
	case "vmess":
		if p.ForceTLS && !tlsOn {
			return errors.New("TLS required")
		}
		if p.RequireEncryption {
			cipher := strings.ToLower(node.Cipher())
			if cipher != "" && cipher != "auto" && cipher != "aes-128-gcm" && cipher != "chacha20-poly1305" {
				return errors.New("VMess authenticated encryption required")
			}
			if hasNonZeroAlterID(c) {
				return errors.New("VMess authenticated encryption required")
			}
		}
	case "ss", "shadowsocks":
		if p.RequireEncryption {
			switch strings.ToLower(node.Cipher()) {
			case "aes-128-gcm", "aes-192-gcm", "aes-256-gcm", "chacha20-ietf-poly1305", "xchacha20-ietf-poly1305", "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305":
			default:
				return errors.New("Shadowsocks authenticated encryption required")
			}
		}
	case "wireguard", "snell", "mieru":
	default:
		if p.RequireEncryption {
			return errors.New("unsupported secure proxy protocol")
		}
	}
	return nil
}

// HasExternalTLS reports whether node uses an outer TLS, REALITY, or QUIC-TLS
// transport wrapper (as opposed to bare encrypted protocols such as plain
// Shadowsocks or WireGuard). Protocols without a real TLS wrapper (including
// fake simple-obfs framing) return false.
func HasExternalTLS(node codec.Node) bool {
	if node.Config == nil {
		return false
	}
	c := node.Config
	switch node.Protocol() {
	case "trojan", "hysteria", "hysteria2", "hy2", "tuic", "anytls", "naive":
		if node.Format == codec.SingBoxJSON {
			return isTLSEnabled(node)
		}
		return c["tls"] == nil || c["tls"] == true
	case "vless", "vmess":
		return isTLSEnabled(node) || node.HasReality()
	case "http", "socks5", "socks":
		return isTLSEnabled(node)
	case "ss", "shadowsocks":
		plugin, _ := c["plugin"].(string)
		switch strings.ToLower(strings.TrimSpace(plugin)) {
		case "shadow-tls", "restls":
			return true
		case "v2ray-plugin", "gost-plugin":
			if opts, ok := c["plugin-opts"].(map[string]any); ok && opts["tls"] == true {
				return true
			}
			if raw, ok := c["plugin_opts"].(string); ok && singBoxPluginOptsHasTLS(raw) {
				return true
			}
		}
		return false
	default:
		return false
	}
}

func singBoxPluginOptsHasTLS(raw string) bool {
	for _, part := range strings.Split(raw, ";") {
		token := strings.ToLower(strings.TrimSpace(part))
		if token == "tls" || token == "tls=true" || token == "tls=1" {
			return true
		}
	}
	return false
}

// isTLSEnabled checks TLS activation strictly according to node.Format schema.
func isTLSEnabled(node codec.Node) bool {
	if node.Config == nil {
		return false
	}
	if node.Format == codec.SingBoxJSON {
		tls, ok := node.Config["tls"].(map[string]any)
		return ok && tls["enabled"] == true
	}
	return node.Config["tls"] == true
}

// isPlaintextOnlyHTTPPort reports well-known HTTP-only ports (including Cloudflare's
// plaintext HTTP ports) where speculatively enabling TLS on a non-TLS config will
// virtually never complete a TLS handshake. Inputs that already specify tls=true on
// these ports remain accepted; only speculative UpgradeTLS skips them.
func isPlaintextOnlyHTTPPort(port int) bool {
	switch port {
	case 80, 8080, 8880, 2052, 2082, 2086, 2095:
		return true
	default:
		return false
	}
}

// applyForcedTLS mutates a cloned node config to enable TLS on protocols that
// support a TLS transport switch. Already-valid Clash native-TLS protocols
// (trojan/hysteria2/etc. with omitted tls) are left untouched to preserve identities.
// Speculative upgrades skip well-known plaintext-only HTTP ports so obviously
// non-TLS inputs are dropped at ingestion rather than wasting catalog and probe budgets.
// SingBoxJSON "socks" outbounds have no tls schema field and are not mutated.
func applyForcedTLS(node *codec.Node) {
	if node == nil || node.Config == nil {
		return
	}
	c := node.Config
	kind := node.Protocol()
	switch kind {
	case "http", "vless", "vmess":
		if !isTLSEnabled(*node) && isPlaintextOnlyHTTPPort(node.Port()) {
			return
		}
		if node.Format == codec.SingBoxJSON {
			enableSingBoxTLS(c)
		} else {
			c["tls"] = true
		}
	case "socks5", "socks":
		if !isTLSEnabled(*node) && isPlaintextOnlyHTTPPort(node.Port()) {
			return
		}
		if node.Format != codec.SingBoxJSON {
			c["tls"] = true
		}
	case "trojan", "hysteria", "hysteria2", "hy2", "tuic", "anytls", "naive":
		if node.Format == codec.SingBoxJSON {
			if !isTLSEnabled(*node) {
				enableSingBoxTLS(c)
			}
		} else if c["tls"] != nil && c["tls"] != true {
			c["tls"] = true
		}
	}
}

func enableSingBoxTLS(c map[string]any) {
	if existing, ok := c["tls"].(map[string]any); ok {
		existing["enabled"] = true
		return
	}
	c["tls"] = map[string]any{"enabled": true}
}

// CheckGraph validates the dependency DAG and checks every node against p.
func (p Policy) CheckGraph(nodes []codec.Node) error {
	if err := codec.ValidateDependencies(nodes); err != nil {
		return err
	}
	for _, node := range nodes {
		if err := p.Check(node); err != nil {
			return err
		}
	}
	return nil
}

// Normalize applies p to a proxy graph, rewriting TLS bypasses when p.StrictTLS is set,
// dropping nodes failing p.Check along with their dependents, and recomputing identities.
func (p Policy) Normalize(nodes []codec.Node) ([]codec.Node, error) {
	result, _, err := p.NormalizeGraph(nodes)
	return result, err
}

// NormalizeGraph returns normalized nodes conforming to p alongside an oldKey -> newKey map.
func (p Policy) NormalizeGraph(nodes []codec.Node) ([]codec.Node, map[string]string, error) {
	if err := codec.ValidateDependencies(nodes); err != nil {
		return nil, nil, err
	}
	index := make(map[string]codec.Node, len(nodes))
	for _, node := range nodes {
		index[node.Key] = node
	}
	done := make(map[string]bool, len(nodes))
	secure := make(map[string]codec.Node, len(nodes))
	var visit func(string) (codec.Node, bool, error)
	visit = func(key string) (codec.Node, bool, error) {
		if done[key] {
			node, ok := secure[key]
			return node, ok, nil
		}
		done[key] = true
		node := index[key]
		if node.Config == nil {
			return codec.Node{}, false, nil
		}
		if p.StrictTLS {
			node.Config = verifiedCopy(node.Config).(map[string]any)
		} else {
			node.Config = codec.CloneMap(node.Config)
		}
		if p.UpgradeTLS {
			applyForcedTLS(&node)
		}
		if p.Check(node) != nil {
			return codec.Node{}, false, nil
		}
		node.Dependencies = append([]string(nil), node.Dependencies...)
		for i, dep := range node.Dependencies {
			child, ok, err := visit(dep)
			if err != nil || !ok {
				return codec.Node{}, false, err
			}
			node.Dependencies[i] = child.Key
		}
		identity, err := codec.IdentityKey(node.Config, node.Format, node.Dependencies)
		if err != nil {
			return codec.Node{}, false, err
		}
		node.Key = identity
		secure[key] = node
		return node, true, nil
	}
	result := make([]codec.Node, 0, len(nodes))
	seen := make(map[string]bool, len(nodes))
	for _, node := range nodes {
		fixed, ok, err := visit(node.Key)
		if err != nil {
			return nil, nil, err
		}
		if ok && !seen[fixed.Key] {
			result = append(result, fixed)
			seen[fixed.Key] = true
		}
	}
	replacements := make(map[string]string, len(nodes))
	for _, node := range nodes {
		replacements[node.Key] = secure[node.Key].Key
	}
	return result, replacements, codec.ValidateDependencies(result)
}

func isBypassKey(key string) bool {
	return key == "skip-cert-verify" || key == "skip_cert_verify" || key == "insecure" || key == "allowInsecure"
}

func hasNonZeroAlterID(c map[string]any) bool {
	for _, k := range []string{"alterId", "alter_id", "alter-id"} {
		v, exists := c[k]
		if !exists || v == nil {
			continue
		}
		switch val := v.(type) {
		case int:
			if val != 0 {
				return true
			}
		case int64:
			if val != 0 {
				return true
			}
		case uint64:
			if val != 0 {
				return true
			}
		case float64:
			if val != 0 {
				return true
			}
		case string:
			s := strings.TrimSpace(val)
			if s != "" && s != "0" {
				return true
			}
		default:
			return true
		}
	}
	return false
}

func bypass(value any) bool {
	switch value := value.(type) {
	case map[string]any:
		for key, child := range value {
			if key == "headers" {
				continue
			}
			if isBypassKey(key) && child != false && child != nil {
				return true
			}
			if bypass(child) {
				return true
			}
		}
	case []any:
		for _, child := range value {
			if bypass(child) {
				return true
			}
		}
	}
	return false
}

func verifiedCopy(value any) any {
	switch value := value.(type) {
	case map[string]any:
		result := make(map[string]any, len(value))
		for key, child := range value {
			if key == "headers" {
				if m, ok := child.(map[string]any); ok {
					result[key] = codec.CloneMap(m)
				} else {
					result[key] = child
				}
			} else if isBypassKey(key) {
				result[key] = false
			} else {
				result[key] = verifiedCopy(child)
			}
		}
		return result
	case []any:
		result := make([]any, len(value))
		for i, child := range value {
			result[i] = verifiedCopy(child)
		}
		return result
	}
	return value
}
