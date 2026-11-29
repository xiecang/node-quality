package engine

import (
	"context"
	"testing"

	"github.com/xiecang/node-quality/v2/codec"
)

func TestCheckSingBoxNaiveOutbounds(t *testing.T) {
	ctx := context.Background()
	valid := []byte(`{
		"log": {"disabled": true},
		"dns": {"servers": [{"type": "local", "tag": "local"}]},
		"outbounds": [
			{"type": "selector", "tag": "proxy", "outbounds": ["naive-h2", "naive-h3", "direct"]},
			{
				"type": "naive",
				"tag": "naive-h2",
				"server": "o1.network.xiecang.cc",
				"server_port": 443,
				"username": "u",
				"password": "p",
				"udp_over_tcp": true,
				"tls": {"enabled": true, "server_name": "o1.network.xiecang.cc"}
			},
			{
				"type": "naive",
				"tag": "naive-h3",
				"server": "o1.network.xiecang.cc",
				"server_port": 443,
				"username": "u",
				"password": "p",
				"quic": true,
				"quic_congestion_control": "bbr",
				"udp_over_tcp": true,
				"tls": {"enabled": true, "server_name": "o1.network.xiecang.cc"}
			},
			{"type": "direct", "tag": "direct"}
		],
		"route": {"default_domain_resolver": "local", "final": "proxy"}
	}`)
	if err := CheckSingBox(ctx, valid); err != nil {
		t.Fatalf("CheckSingBox(valid naive) failed: %v", err)
	}

	insecure := []byte(`{
		"log": {"disabled": true},
		"outbounds": [
			{
				"type": "naive",
				"tag": "naive-bad",
				"server": "o1.network.xiecang.cc",
				"server_port": 443,
				"username": "u",
				"password": "p",
				"tls": {"enabled": true, "server_name": "o1.network.xiecang.cc", "insecure": true}
			}
		]
	}`)
	if err := CheckSingBox(ctx, insecure); err == nil {
		t.Fatal("expected CheckSingBox to reject naive with tls.insecure=true")
	}

	badDetour := []byte(`{
		"log": {"disabled": true},
		"outbounds": [
			{
				"type": "naive",
				"tag": "naive-bad-detour",
				"server": "o1.network.xiecang.cc",
				"server_port": 443,
				"username": "u",
				"password": "p",
				"detour": "missing-tag",
				"tls": {"enabled": true, "server_name": "o1.network.xiecang.cc"}
			}
		]
	}`)
	if err := CheckSingBox(ctx, badDetour); err == nil {
		t.Fatal("expected CheckSingBox to reject naive with missing detour")
	}
}

func TestRelayCapabilitiesNaive(t *testing.T) {
	h2, err := codec.NewNode(map[string]any{
		"name": "n-h2", "type": "naive", "server": "o1.network.xiecang.cc", "port": 443,
		"username": "u", "password": "p",
	}, codec.ClashYAML)
	if err != nil {
		t.Fatal(err)
	}
	if caps := RelayCapabilities(h2); caps.RequiresUDP || caps.SupportsTCP || caps.SupportsUDP {
		t.Fatalf("unexpected naive h2 caps: %+v", caps)
	}

	h3, err := codec.NewNode(map[string]any{
		"name": "n-h3", "type": "naive", "server": "o1.network.xiecang.cc", "port": 443,
		"username": "u", "password": "p", "quic": true,
	}, codec.ClashYAML)
	if err != nil {
		t.Fatal(err)
	}
	if caps := RelayCapabilities(h3); !caps.RequiresUDP || caps.SupportsTCP || caps.SupportsUDP {
		t.Fatalf("unexpected naive h3 caps: %+v", caps)
	}
}
