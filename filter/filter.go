package filter

import (
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/expr-lang/expr"
	"github.com/expr-lang/expr/ast"
	"github.com/expr-lang/expr/vm"
	"github.com/xiecang/node-quality/v2/codec"
)

// Env defines the normalized evaluation environment exposed to filter expressions,
// hiding raw format differences between Clash YAML and sing-box JSON configurations.
type Env struct {
	Name     string         `expr:"name"`
	RawName  string         `expr:"raw_name"`
	Type     string         `expr:"type"`
	Server   string         `expr:"server"`
	Port     int            `expr:"port"`
	Network  string         `expr:"network"`
	TLS      bool           `expr:"tls"`
	UDP      bool           `expr:"udp"`
	Relay    bool           `expr:"relay"`
	Hidden   bool           `expr:"hidden"`
	SNI      string         `expr:"sni"`
	ALPN     []string       `expr:"alpn"`
	Reality  bool           `expr:"reality"`
	ECH      bool           `expr:"ech"`
	Insecure bool           `expr:"insecure"`
	Cipher   string         `expr:"cipher"`
	Host     string         `expr:"host"`
	Path     string         `expr:"path"`
	Plugin   string         `expr:"plugin"`
	Config   map[string]any `expr:"config"`
}

var (
	emptyConfigMap = map[string]any{}
	emptyALPN      = []string{}

	configDependentFields = map[string]bool{
		"type":     true,
		"server":   true,
		"port":     true,
		"network":  true,
		"tls":      true,
		"udp":      true,
		"sni":      true,
		"alpn":     true,
		"reality":  true,
		"ech":      true,
		"insecure": true,
		"cipher":   true,
		"host":     true,
		"path":     true,
		"plugin":   true,
		"config":   true,
	}
)

// NewEnv constructs a normalized expression environment for a node.
func NewEnv(n codec.Node, displayName string) Env {
	if displayName == "" {
		displayName = n.Name
	}
	cfg := n.Config
	if cfg == nil {
		cfg = emptyConfigMap
	}
	alpn := n.ALPN()
	if alpn == nil {
		alpn = emptyALPN
	}
	return Env{
		Name:     displayName,
		RawName:  n.Name,
		Type:     n.Protocol(),
		Server:   n.Server(),
		Port:     n.Port(),
		Network:  n.Network(),
		TLS:      n.HasTLS(),
		UDP:      n.SupportsUDP(),
		Relay:    len(n.Dependencies) > 0,
		Hidden:   n.Hidden || cfg["hidden"] == true,
		SNI:      n.SNI(),
		ALPN:     alpn,
		Reality:  n.HasReality(),
		ECH:      n.HasECH(),
		Insecure: n.InsecureTLS(),
		Cipher:   n.Cipher(),
		Host:     n.TransportHost(),
		Path:     n.TransportPath(),
		Plugin:   n.Plugin(),
		Config:   cfg,
	}
}

func newNameOnlyEnv(n codec.Node, displayName string) Env {
	if displayName == "" {
		displayName = n.Name
	}
	return Env{
		Name:    displayName,
		RawName: n.Name,
		Relay:   len(n.Dependencies) > 0,
		Hidden:  n.Hidden || (n.Config != nil && n.Config["hidden"] == true),
		ALPN:    emptyALPN,
		Config:  emptyConfigMap,
	}
}

type Options struct {
	Filter string `json:"filter,omitempty" yaml:"filter"`
}

type compiledAssets struct {
	regexes []*regexp.Regexp
	paths   [][]pathSegment
}

func (a *compiledAssets) addRegex(pattern string) (int, error) {
	re, err := compileCaseInsensitiveRE(pattern)
	if err != nil {
		return 0, err
	}
	idx := len(a.regexes)
	a.regexes = append(a.regexes, re)
	return idx, nil
}

func (a *compiledAssets) addPath(raw string) (int, error) {
	segs, err := parseFieldPath(raw)
	if err != nil {
		return 0, err
	}
	idx := len(a.paths)
	a.paths = append(a.paths, segs)
	return idx, nil
}

type filterPatcher struct {
	assets      *compiledAssets
	needsConfig bool
	err         error
}

func (p *filterPatcher) Visit(node *ast.Node) {
	if p.err != nil || node == nil || *node == nil {
		return
	}
	switch n := (*node).(type) {
	case *ast.IdentifierNode:
		if configDependentFields[n.Value] {
			p.needsConfig = true
		}
	case *ast.CallNode:
		callee, ok := n.Callee.(*ast.IdentifierNode)
		if !ok {
			return
		}
		switch callee.Value {
		case "has":
			if len(n.Arguments) != 1 {
				return
			}
			if lit, ok := n.Arguments[0].(*ast.StringNode); ok {
				idx, err := p.assets.addRegex(lit.Value)
				if err != nil {
					p.err = err
					return
				}
				ast.Patch(node, &ast.CallNode{
					Callee: &ast.IdentifierNode{Value: "__imatchIdx"},
					Arguments: []ast.Node{
						&ast.IdentifierNode{Value: "name"},
						&ast.IntegerNode{Value: idx},
					},
				})
				return
			}
			ast.Patch(node, &ast.CallNode{
				Callee: &ast.IdentifierNode{Value: "imatch"},
				Arguments: []ast.Node{
					&ast.IdentifierNode{Value: "name"},
					n.Arguments[0],
				},
			})
		case "imatch":
			if len(n.Arguments) != 2 {
				return
			}
			if lit, ok := n.Arguments[1].(*ast.StringNode); ok {
				idx, err := p.assets.addRegex(lit.Value)
				if err != nil {
					p.err = err
					return
				}
				ast.Patch(node, &ast.CallNode{
					Callee: &ast.IdentifierNode{Value: "__imatchIdx"},
					Arguments: []ast.Node{
						n.Arguments[0],
						&ast.IntegerNode{Value: idx},
					},
				})
			}
		case "field":
			p.needsConfig = true
			if len(n.Arguments) != 1 {
				return
			}
			if lit, ok := n.Arguments[0].(*ast.StringNode); ok {
				idx, err := p.assets.addPath(lit.Value)
				if err != nil {
					p.err = err
					return
				}
				ast.Patch(node, &ast.CallNode{
					Callee: &ast.IdentifierNode{Value: "__fieldIdx"},
					Arguments: []ast.Node{
						&ast.IdentifierNode{Value: "config"},
						&ast.IntegerNode{Value: idx},
					},
				})
				return
			}
			ast.Patch(node, &ast.CallNode{
				Callee: &ast.IdentifierNode{Value: "__fieldDyn"},
				Arguments: []ast.Node{
					&ast.IdentifierNode{Value: "config"},
					n.Arguments[0],
				},
			})
		case "hasField":
			p.needsConfig = true
			if len(n.Arguments) != 1 {
				return
			}
			if lit, ok := n.Arguments[0].(*ast.StringNode); ok {
				idx, err := p.assets.addPath(lit.Value)
				if err != nil {
					p.err = err
					return
				}
				ast.Patch(node, &ast.CallNode{
					Callee: &ast.IdentifierNode{Value: "__hasFieldIdx"},
					Arguments: []ast.Node{
						&ast.IdentifierNode{Value: "config"},
						&ast.IntegerNode{Value: idx},
					},
				})
				return
			}
			ast.Patch(node, &ast.CallNode{
				Callee: &ast.IdentifierNode{Value: "__hasFieldDyn"},
				Arguments: []ast.Node{
					&ast.IdentifierNode{Value: "config"},
					n.Arguments[0],
				},
			})
		case "fieldMatch":
			p.needsConfig = true
			if len(n.Arguments) != 2 {
				return
			}
			pLit, pOK := n.Arguments[0].(*ast.StringNode)
			rLit, rOK := n.Arguments[1].(*ast.StringNode)
			if pOK && rOK {
				pIdx, err := p.assets.addPath(pLit.Value)
				if err != nil {
					p.err = err
					return
				}
				rIdx, err := p.assets.addRegex(rLit.Value)
				if err != nil {
					p.err = err
					return
				}
				ast.Patch(node, &ast.CallNode{
					Callee: &ast.IdentifierNode{Value: "__fieldMatchIdx"},
					Arguments: []ast.Node{
						&ast.IdentifierNode{Value: "config"},
						&ast.IntegerNode{Value: pIdx},
						&ast.IntegerNode{Value: rIdx},
					},
				})
				return
			}
			ast.Patch(node, &ast.CallNode{
				Callee: &ast.IdentifierNode{Value: "__fieldMatchDyn"},
				Arguments: []ast.Node{
					&ast.IdentifierNode{Value: "config"},
					n.Arguments[0],
					n.Arguments[1],
				},
			})
		}
	}
}

// Selector is an immutable, concurrency-safe compiled node selector backed by
// github.com/expr-lang/expr bytecode.
type Selector struct {
	expression  string
	program     *vm.Program
	needsConfig bool
}

func Compile(options Options) (*Selector, error) {
	s := &Selector{expression: strings.TrimSpace(options.Filter)}
	if len(s.expression) > 4096 {
		return nil, errors.New("filter expression exceeds 4096 bytes")
	}
	if s.expression != "" {
		assets := &compiledAssets{}
		patcher := &filterPatcher{assets: assets}
		prog, err := expr.Compile(
			s.expression,
			expr.Env(Env{}),
			expr.AsBool(),
			expr.MaxNodes(256),
			expr.Patch(patcher),
			expr.Function("has", func(params ...any) (any, error) {
				return false, errors.New("unrewritten has call")
			}, new(func(string) bool)),
			expr.Function("imatch", func(params ...any) (any, error) {
				re, err := compileCaseInsensitiveRE(params[1].(string))
				if err != nil {
					return false, err
				}
				return re.MatchString(params[0].(string)), nil
			}, new(func(string, string) bool)),
			expr.Function("field", func(params ...any) (any, error) {
				return nil, errors.New("unrewritten field call")
			}, new(func(string) any)),
			expr.Function("hasField", func(params ...any) (any, error) {
				return false, errors.New("unrewritten hasField call")
			}, new(func(string) bool)),
			expr.Function("fieldMatch", func(params ...any) (any, error) {
				return false, errors.New("unrewritten fieldMatch call")
			}, new(func(string, string) bool)),
			expr.Function("__imatchIdx", func(params ...any) (any, error) {
				idx := params[1].(int)
				return assets.regexes[idx].MatchString(params[0].(string)), nil
			}, new(func(string, int) bool)),
			expr.Function("__fieldIdx", func(params ...any) (any, error) {
				idx := params[1].(int)
				return lookupField(params[0], assets.paths[idx]), nil
			}, new(func(map[string]any, int) any)),
			expr.Function("__fieldDyn", func(params ...any) (any, error) {
				segs, err := parseFieldPath(params[1].(string))
				if err != nil {
					return nil, err
				}
				return lookupField(params[0], segs), nil
			}, new(func(map[string]any, string) any)),
			expr.Function("__hasFieldIdx", func(params ...any) (any, error) {
				idx := params[1].(int)
				return hasFieldValue(params[0], assets.paths[idx]), nil
			}, new(func(map[string]any, int) bool)),
			expr.Function("__hasFieldDyn", func(params ...any) (any, error) {
				segs, err := parseFieldPath(params[1].(string))
				if err != nil {
					return false, err
				}
				return hasFieldValue(params[0], segs), nil
			}, new(func(map[string]any, string) bool)),
			expr.Function("__fieldMatchIdx", func(params ...any) (any, error) {
				pIdx := params[1].(int)
				rIdx := params[2].(int)
				return matchField(params[0], assets.paths[pIdx], assets.regexes[rIdx]), nil
			}, new(func(map[string]any, int, int) bool)),
			expr.Function("__fieldMatchDyn", func(params ...any) (any, error) {
				segs, err := parseFieldPath(params[1].(string))
				if err != nil {
					return false, err
				}
				re, err := compileCaseInsensitiveRE(params[2].(string))
				if err != nil {
					return false, err
				}
				return matchField(params[0], segs, re), nil
			}, new(func(map[string]any, string, string) bool)),
		)
		if patcher.err != nil {
			return nil, fmt.Errorf("invalid filter expression: %w", patcher.err)
		}
		if err != nil {
			return nil, fmt.Errorf("invalid filter expression: %w", err)
		}
		s.program = prog
		s.needsConfig = patcher.needsConfig
	}
	return s, nil
}

func (s *Selector) Expression() string {
	if s == nil {
		return ""
	}
	return s.expression
}

func (s *Selector) Active() bool {
	return s != nil && s.program != nil
}

// NeedsConfig reports whether evaluating the compiled filter accesses node
// configuration fields beyond name/raw_name/hidden/relay metadata.
func (s *Selector) NeedsConfig() bool {
	return s != nil && s.program != nil && s.needsConfig
}

// Match evaluates each node independently against the compiled expression.
func (s *Selector) Match(nodes []codec.Node) ([]bool, error) {
	return s.MatchDisplay(nodes, nil)
}

// MatchDisplay evaluates the filter expression against normalized node attributes,
// using display names for `name` when provided while keeping `raw_name` original.
func (s *Selector) MatchDisplay(nodes []codec.Node, display map[string]string) ([]bool, error) {
	result := make([]bool, len(nodes))
	if s == nil || s.program == nil {
		for i := range result {
			result[i] = true
		}
		return result, nil
	}
	var machine vm.VM
	for i, n := range nodes {
		displayName := n.Name
		if name, ok := display[n.Key]; ok && name != "" {
			displayName = name
		}
		var env Env
		if s.needsConfig {
			env = NewEnv(n, displayName)
		} else {
			env = newNameOnlyEnv(n, displayName)
		}
		out, err := machine.Run(s.program, env)
		if err != nil {
			return nil, fmt.Errorf("filter evaluation failed on node %q: %w", n.Name, err)
		}
		matched, ok := out.(bool)
		if !ok {
			return nil, errors.New("filter expression did not evaluate to bool")
		}
		result[i] = matched
	}
	return result, nil
}

// Prune removes rejected nodes and all downstream paths depending on them in O(N+E)
// without ever restoring a rejected upstream dependency.
func (s *Selector) Prune(nodes []codec.Node) ([]codec.Node, error) {
	return s.PruneDisplay(nodes, nil)
}

// PruneDisplay evaluates the filter using display names for `name` (while keeping
// `raw_name` original) and prunes rejected nodes along with all downstream dependants.
func (s *Selector) PruneDisplay(nodes []codec.Node, display map[string]string) ([]codec.Node, error) {
	mask, err := s.MatchDisplay(nodes, display)
	if err != nil {
		return nil, err
	}
	reverse := make(map[string][]int, len(nodes))
	known := make(map[string]bool, len(nodes))
	var rejected []int
	for i, n := range nodes {
		known[n.Key] = true
		for _, dep := range n.Dependencies {
			reverse[dep] = append(reverse[dep], i)
		}
		if !mask[i] {
			rejected = append(rejected, i)
		}
	}
	for i, n := range nodes {
		for _, dep := range n.Dependencies {
			if !known[dep] && mask[i] {
				mask[i] = false
				rejected = append(rejected, i)
			}
		}
	}
	for head := 0; head < len(rejected); head++ {
		for _, child := range reverse[nodes[rejected[head]].Key] {
			if mask[child] {
				mask[child] = false
				rejected = append(rejected, child)
			}
		}
	}
	result := make([]codec.Node, 0, len(nodes)-len(rejected))
	for i, node := range nodes {
		if mask[i] {
			result = append(result, node)
		}
	}
	return result, nil
}
