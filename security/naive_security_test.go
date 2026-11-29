package security

import (
	"testing"

	"github.com/xiecang/node-quality/v2/codec"
)

func TestPolicyAllowsSecureNaive(t *testing.T) {
	n, err := codec.NewNode(map[string]any{
		"name":         "SGP-o1-naive-h2",
		"type":         "naive",
		"server":       "o1.network.xiecang.cc",
		"port":         443,
		"username":     "user",
		"password":     "pass",
		"servername":   "o1.network.xiecang.cc",
		"udp-over-tcp": true,
	}, codec.ClashYAML)
	if err != nil {
		t.Fatal(err)
	}
	normalized, err := Normalize([]codec.Node{n})
	if err != nil {
		t.Fatalf("Normalize(naive) failed: %v", err)
	}
	if len(normalized) != 1 || normalized[0].Name != "SGP-o1-naive-h2" {
		t.Fatalf("expected naive node retained by security.Normalize, got %d nodes", len(normalized))
	}

	noTLS, err := codec.NewNode(map[string]any{
		"name":     "bad-naive",
		"type":     "naive",
		"server":   "o1.network.xiecang.cc",
		"port":     443,
		"username": "user",
		"password": "pass",
		"tls":      false,
	}, codec.ClashYAML)
	if err != nil {
		t.Fatal(err)
	}
	if err := DefaultPolicy().Check(noTLS); err == nil {
		t.Fatal("expected naive with tls=false to fail security policy")
	}
}
