package filter

import (
	"fmt"
	"testing"

	"github.com/xiecang/node-quality/v2/codec"
)

func BenchmarkFilterMatchDisplay(b *testing.B) {
	nodes := make([]codec.Node, 2000)
	for i := range nodes {
		n, err := codec.NewNode(map[string]any{
			"name":       fmt.Sprintf("HK-Node-%04d", i),
			"type":       "vless",
			"server":     "hk.example.com",
			"port":       443,
			"uuid":       fmt.Sprintf("11111111-1111-1111-1111-%012d", i),
			"tls":        true,
			"network":    "ws",
			"servername": "cdn.example.com",
		}, codec.ClashYAML)
		if err != nil {
			b.Fatal(err)
		}
		nodes[i] = n
	}
	sel, err := Compile(Options{
		Filter: `raw_name matches "^HK-Node-" && type == "vless" && tls && network == "ws" && port == 443`,
	})
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := sel.MatchDisplay(nodes, nil); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkFilterEnhancedHelpers(b *testing.B) {
	nodes := make([]codec.Node, 2000)
	for i := range nodes {
		n, err := codec.NewNode(map[string]any{
			"name":       fmt.Sprintf("HK-Node-%04d", i),
			"type":       "vless",
			"server":     "hk.example.com",
			"port":       443,
			"uuid":       fmt.Sprintf("11111111-1111-1111-1111-%012d", i),
			"tls":        true,
			"network":    "ws",
			"servername": "cdn.example.com",
			"alpn":       []any{"h3", "h2"},
			"ws-opts":    map[string]any{"path": "/ws", "headers": map[string]any{"Host": "hk-edge.example.com"}},
		}, codec.ClashYAML)
		if err != nil {
			b.Fatal(err)
		}
		nodes[i] = n
	}

	b.Run("has_name_only", func(b *testing.B) {
		sel, err := Compile(Options{Filter: `has("^hk-node-") and not has("倍率")`})
		if err != nil {
			b.Fatal(err)
		}
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			if _, err := sel.MatchDisplay(nodes, nil); err != nil {
				b.Fatal(err)
			}
		}
	})

	b.Run("fieldMatch_deep_path", func(b *testing.B) {
		sel, err := Compile(Options{Filter: `has("^hk-node-") and "h3" in alpn and fieldMatch("ws-opts.headers.Host", "^hk-edge")`})
		if err != nil {
			b.Fatal(err)
		}
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			if _, err := sel.MatchDisplay(nodes, nil); err != nil {
				b.Fatal(err)
			}
		}
	})
}
