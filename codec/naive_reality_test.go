package codec

import "testing"

func TestNaiveCodecConversions(t *testing.T) {
	h2Node, err := NewNode(map[string]any{
		"name":         "SGP-o1-naive-h2",
		"type":         "naive",
		"server":       "o1.network.xiecang.cc",
		"port":         443,
		"username":     "alice",
		"password":     "secret-pass",
		"servername":   "o1.network.xiecang.cc",
		"udp-over-tcp": true,
		"extra-headers": map[string]any{
			"User-Agent": "Mozilla/5.0",
		},
	}, ClashYAML)
	if err != nil {
		t.Fatalf("NewNode(naive h2) failed: %v", err)
	}
	if _, err := ClashConfig(h2Node); err == nil {
		t.Fatal("expected ClashConfig to reject naive node")
	}

	h3Node, err := NewNode(map[string]any{
		"name":                    "SGP-o1-naive-h3",
		"type":                    "naive",
		"server":                  "o1.network.xiecang.cc",
		"port":                    443,
		"username":                "alice",
		"password":                "secret-pass",
		"servername":              "o1.network.xiecang.cc",
		"quic":                    true,
		"quic-congestion-control": "bbr",
		"udp-over-tcp":            true,
	}, ClashYAML)
	if err != nil {
		t.Fatalf("NewNode(naive h3) failed: %v", err)
	}

	outs, eps, err := EncodeSingBoxNodes([]Node{h2Node, h3Node}, map[string]string{
		h2Node.Key: h2Node.Name,
		h3Node.Key: h3Node.Name,
	})
	if err != nil {
		t.Fatalf("EncodeSingBoxNodes(naive) failed: %v", err)
	}
	if len(eps) != 0 || len(outs) != 2 {
		t.Fatalf("expected 2 outbounds and 0 endpoints, got %d / %d", len(outs), len(eps))
	}

	o0 := outs[0]
	if o0["type"] != "naive" || o0["username"] != "alice" || o0["udp_over_tcp"] != true {
		t.Fatalf("unexpected naive h2 outbound: %#v", o0)
	}
	tls0, ok := o0["tls"].(map[string]any)
	if !ok || tls0["enabled"] != true || tls0["server_name"] != "o1.network.xiecang.cc" {
		t.Fatalf("unexpected naive h2 tls: %#v", o0["tls"])
	}
	if _, hasInsecure := tls0["insecure"]; hasInsecure {
		t.Fatalf("naive tls must not contain insecure: %#v", tls0)
	}

	o1 := outs[1]
	if o1["quic"] != true || o1["quic_congestion_control"] != "bbr" {
		t.Fatalf("unexpected naive h3 outbound: %#v", o1)
	}

	badSkip, err := NewNode(map[string]any{
		"name":             "bad-naive",
		"type":             "naive",
		"server":           "o1.network.xiecang.cc",
		"port":             443,
		"username":         "alice",
		"password":         "secret-pass",
		"skip-cert-verify": true,
	}, ClashYAML)
	if err != nil {
		t.Fatalf("NewNode(bad-naive) failed: %v", err)
	}
	if _, _, err := EncodeSingBoxNodes([]Node{badSkip}, map[string]string{badSkip.Key: badSkip.Name}); err == nil {
		t.Fatal("expected skip-cert-verify: true on naive to fail")
	}
}

func TestRealityMLKEM768AndXHTTPCodec(t *testing.T) {
	realityNode, err := NewNode(map[string]any{
		"name":               "SGP-o4-reality-443",
		"type":               "vless",
		"server":             "o4.network.xiecang.cc",
		"port":               443,
		"uuid":               "11111111-2222-3333-4444-555555555555",
		"network":            "tcp",
		"tls":                true,
		"udp":                true,
		"flow":               "xtls-rprx-vision",
		"servername":         "www.smu.edu.sg",
		"client-fingerprint": "chrome",
		"reality-opts": map[string]any{
			"public-key":             "dGVzdC1wdWJsaWMta2V5",
			"short-id":               "0123456789abcdef",
			"support-x25519mlkem768": true,
		},
	}, ClashYAML)
	if err != nil {
		t.Fatalf("NewNode(reality mlkem768) failed: %v", err)
	}
	clashCfg, err := ClashConfig(realityNode)
	if err != nil {
		t.Fatalf("ClashConfig(reality mlkem768) failed: %v", err)
	}
	ro, ok := clashCfg["reality-opts"].(map[string]any)
	if !ok || ro["support-x25519mlkem768"] != true {
		t.Fatalf("expected support-x25519mlkem768 preserved in ClashConfig: %#v", clashCfg["reality-opts"])
	}
	if _, _, err := EncodeSingBoxNodes([]Node{realityNode}, map[string]string{realityNode.Key: realityNode.Name}); err == nil {
		t.Fatal("expected EncodeSingBoxNodes to reject reality node requiring support-x25519mlkem768")
	}

	xhttpNode, err := NewNode(map[string]any{
		"name":               "SGP-o1-xhttp-cf",
		"type":               "vless",
		"server":             "x1.network.xiecang.cc",
		"port":               443,
		"uuid":               "11111111-2222-3333-4444-555555555555",
		"network":            "xhttp",
		"tls":                true,
		"servername":         "x1.network.xiecang.cc",
		"client-fingerprint": "chrome",
		"xhttp-opts": map[string]any{
			"path": "/secret-xhttp",
			"mode": "auto",
		},
	}, ClashYAML)
	if err != nil {
		t.Fatalf("NewNode(xhttp) failed: %v", err)
	}
	if _, err := ClashConfig(xhttpNode); err != nil {
		t.Fatalf("ClashConfig(xhttp) failed: %v", err)
	}
	if _, _, err := EncodeSingBoxNodes([]Node{xhttpNode}, map[string]string{xhttpNode.Key: xhttpNode.Name}); err == nil {
		t.Fatal("expected EncodeSingBoxNodes to reject xhttp node")
	}
}
