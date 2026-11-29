package security

import (
	"errors"
	"strings"

	"github.com/xiecang/node-quality/v2/codec"
)

// Policy configures node transport security verification and normalization.
// The zero value is permissive; use DefaultPolicy() to enforce encrypted transports
// and strict TLS certificate verification.
type Policy struct {
	// RequireEncryption enforces authenticated transport encryption (rejecting plaintext HTTP,
	// unencrypted VLESS/SOCKS5, legacy Shadowsocks ciphers, and non-AEAD VMess).
	// When false, those protocols and ciphers are permitted.
	RequireEncryption bool
	// StrictTLS rejects (in Check) or rewrites to false (in Normalize) TLS certificate
	// verification bypass keys (skip-cert-verify, skip_cert_verify, insecure, allowInsecure).
	StrictTLS bool
}

// DefaultPolicy returns the default encrypted security policy requiring both
// transport encryption and strict TLS certificate verification.
func DefaultPolicy() Policy {
	return Policy{
		RequireEncryption: true,
		StrictTLS:         true,
	}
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
	if !p.RequireEncryption {
		return nil
	}
	c := node.Config
	kind := node.Protocol()
	tlsEnabled := c["tls"] == true
	if tls, ok := c["tls"].(map[string]any); ok {
		tlsEnabled = tls["enabled"] == true
	}
	switch kind {
	case "http":
		return errors.New("HTTP proxy forbidden")
	case "trojan", "hysteria", "hysteria2", "hy2", "tuic", "anytls", "naive":
		if node.Format == codec.SingBoxJSON && !tlsEnabled {
			return errors.New("TLS required")
		}
		if node.Format != codec.SingBoxJSON && isFalsy(c["tls"]) {
			return errors.New("TLS required")
		}
	case "vless", "socks5", "socks":
		if !tlsEnabled {
			return errors.New("unencrypted proxy forbidden")
		}
	case "vmess":
		cipher := strings.ToLower(node.Cipher())
		if cipher != "" && cipher != "auto" && cipher != "aes-128-gcm" && cipher != "chacha20-poly1305" {
			return errors.New("VMess authenticated encryption required")
		}
		if hasNonZeroAlterID(c) {
			return errors.New("VMess authenticated encryption required")
		}
	case "ss", "shadowsocks":
		switch strings.ToLower(node.Cipher()) {
		case "aes-128-gcm", "aes-192-gcm", "aes-256-gcm", "chacha20-ietf-poly1305", "xchacha20-ietf-poly1305", "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305":
		default:
			return errors.New("Shadowsocks authenticated encryption required")
		}
	case "wireguard", "snell", "mieru":
	default:
		return errors.New("unsupported secure proxy protocol")
	}
	return nil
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

func isFalsy(v any) bool {
	switch v := v.(type) {
	case bool:
		return !v
	case int:
		return v == 0
	case int64:
		return v == 0
	case uint64:
		return v == 0
	case float64:
		return v == 0
	case string:
		s := strings.ToLower(strings.TrimSpace(v))
		return s == "false" || s == "0"
	}
	return false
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
