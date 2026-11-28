package codec

import (
	"context"
	"fmt"
	"strings"
	"testing"
)

func benchmarkClashNodes(count int) (string, []Node) {
	var sb strings.Builder
	sb.WriteString("proxies:\n")
	nodes := make([]Node, 0, count)
	for i := 0; i < count; i++ {
		fmt.Fprintf(&sb, "- {name: n-%d, type: vless, server: s%d.example.com, port: 443, uuid: 11111111-1111-1111-1111-%012d, tls: true, servername: sni.example.com, network: ws, ws-opts: {path: /ws, headers: {Host: sni.example.com}}}\n", i, i, i)
		n, _ := NewNode(map[string]any{
			"name":       fmt.Sprintf("n-%d", i),
			"type":       "vless",
			"server":     fmt.Sprintf("s%d.example.com", i),
			"port":       443,
			"uuid":       fmt.Sprintf("11111111-1111-1111-1111-%012d", i),
			"tls":        true,
			"servername": "sni.example.com",
			"network":    "ws",
			"ws-opts": map[string]any{
				"path":    "/ws",
				"headers": map[string]any{"Host": "sni.example.com"},
			},
		}, ClashYAML)
		nodes = append(nodes, n)
	}
	return "inline:" + sb.String(), nodes
}

func BenchmarkLoadSourceDetailed(b *testing.B) {
	src, _ := benchmarkClashNodes(1000)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := LoadSourceDetailed(context.Background(), src, nil, func(_ []Node) error { return nil }); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkEncodeSingBoxNodes(b *testing.B) {
	_, nodes := benchmarkClashNodes(200)
	names := RuntimeNames(nodes)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, _, err := EncodeSingBoxNodes(nodes, names); err != nil {
			b.Fatal(err)
		}
	}
}
