//go:build !xcproxy_server

package engine

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"runtime"
	"runtime/pprof"
	"strings"
	"testing"
	"time"

	mc "github.com/metacubex/mihomo/constant"
	mlc "github.com/metacubex/mihomo/listener/config"
	mtuicsrv "github.com/metacubex/mihomo/listener/tuic"
	"github.com/xiecang/node-quality/v2/codec"
)

func TestMihomoWireGuardRemoteDNS(t *testing.T) {
	for _, scenario := range []string{"enabled", "disabled", "invalid_dns"} {
		t.Run(scenario, func(t *testing.T) {
			before := mihomoWireGuardRoutines(t)
			config := map[string]any{
				"name": "fixture", "type": "wireguard", "server": "192.0.2.1", "port": 51820,
				"ip": "10.0.0.2", "private-key": base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32)),
				"public-key":         base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{2}, 32)),
				"remote-dns-resolve": scenario != "disabled", "dns": []any{"1.1.1.1"},
			}
			if scenario == "invalid_dns" {
				config["dns"] = []any{"https://[invalid"}
			}
			node, err := codec.NewNode(config, codec.ClashYAML)
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				if recovered := recover(); recovered != nil {
					t.Fatalf("WireGuard construction panicked: %v", recovered)
				}
			}()
			for range 3 {
				batch, err := OpenBatch(context.Background(), []codec.Node{node}, Mihomo)
				if err != nil {
					t.Fatal(err)
				}
				_, dialErr := batch.Dialer(node.Key)
				if err = batch.Close(); err != nil {
					t.Fatal(err)
				}
				if (dialErr != nil) != (scenario == "invalid_dns") {
					t.Fatalf("unexpected constructor result: %v", dialErr)
				}
			}
			deadline := time.Now().Add(time.Second)
			for mihomoWireGuardRoutines(t) > before && time.Now().Before(deadline) {
				time.Sleep(10 * time.Millisecond)
			}
			if after := mihomoWireGuardRoutines(t); after > before {
				t.Fatalf("WireGuard routines leaked: before=%d after=%d", before, after)
			}
		})
	}
}

func mihomoWireGuardRoutines(t *testing.T) int {
	t.Helper()
	var stacks bytes.Buffer
	if err := pprof.Lookup("goroutine").WriteTo(&stacks, 2); err != nil {
		t.Fatal(err)
	}
	return strings.Count(stacks.String(), "github.com/metacubex/wireguard-go/device.(*Device).Routine")
}

func TestMihomoAllowlistAndUnsafeCapabilities(t *testing.T) {
	cases := []struct {
		name   string
		config map[string]any
	}{
		{"disallowed_tailscale", map[string]any{"name": "ts", "type": "tailscale", "server": "192.0.2.1", "port": 443}},
		{"disallowed_openvpn", map[string]any{"name": "ovpn", "type": "openvpn", "server": "192.0.2.1", "port": 443}},
		{"disallowed_dns", map[string]any{"name": "dns", "type": "dns", "server": "192.0.2.1", "port": 53}},
		{"interface_name", map[string]any{"name": "iface", "type": "socks5", "server": "192.0.2.1", "port": 1080, "interface-name": "lo0"}},
		{"routing_mark", map[string]any{"name": "mark", "type": "socks5", "server": "192.0.2.1", "port": 1080, "routing-mark": 42}},
		{"ca_path", map[string]any{"name": "ca", "type": "trojan", "server": "192.0.2.1", "port": 443, "password": "secret", "ca": "/etc/hosts"}},
		{"cert_path", map[string]any{"name": "cert", "type": "trojan", "server": "192.0.2.1", "port": 443, "password": "secret", "certificate": "/etc/hosts"}},
		{"tls_private_key_path", map[string]any{"name": "pk", "type": "trojan", "server": "192.0.2.1", "port": 443, "password": "secret", "private-key": "/etc/hosts"}},
		{"ssh_private_key_path", map[string]any{"name": "ssh-path", "type": "ssh", "server": "192.0.2.1", "port": 22, "username": "u", "private-key": "/etc/hosts"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			node, err := codec.NewNode(tc.config, codec.ClashYAML)
			if err != nil {
				t.Fatal(err)
			}
			batch, err := OpenBatch(context.Background(), []codec.Node{node}, Mihomo)
			if err != nil {
				t.Fatal(err)
			}
			defer batch.Close()
			_, dialErr := batch.Dialer(node.Key)
			if dialErr == nil || !strings.Contains(dialErr.Error(), "disabled in a measurement runtime") {
				t.Fatalf("expected disabled capability error, got: %v", dialErr)
			}
		})
	}
}

type closeRecorderProxy struct {
	id    int
	order *[]int
}

func (p *closeRecorderProxy) Close() error {
	*p.order = append(*p.order, p.id)
	return nil
}

func TestMihomoDialerNonTCPAndReverseCloseOrder(t *testing.T) {
	d := mihomoDialer{}
	if _, err := d.DialContext(context.Background(), "udp", "192.0.2.1:53"); err == nil || !strings.Contains(err.Error(), "unsupported network") {
		t.Fatalf("expected non-TCP rejection, got: %v", err)
	}

	var closed []int
	b := &Batch{
		mihomoClosers: []io.Closer{
			&closeRecorderProxy{id: 0, order: &closed},
			&closeRecorderProxy{id: 1, order: &closed},
			&closeRecorderProxy{id: 2, order: &closed},
		},
	}
	if err := b.Close(); err != nil {
		t.Fatal(err)
	}
	if len(closed) != 3 || closed[0] != 2 || closed[1] != 1 || closed[2] != 0 {
		t.Fatalf("expected reverse close order [2 1 0], got %v", closed)
	}
}

func TestMihomoRejectsVLESSWebSocketReality(t *testing.T) {
	wsReality, err := codec.NewNode(map[string]any{
		"name": "vless-ws-reality", "type": "vless", "server": "192.0.2.1", "port": 443,
		"uuid": "00000000-0000-0000-0000-000000000001", "tls": true, "network": "ws",
		"servername": "example.com", "client-fingerprint": "chrome",
		"reality-opts": map[string]any{"public-key": "1234567890123456789012345678901234567890123", "short-id": "abcd1234"},
		"ws-opts":      map[string]any{"path": "/ws"},
	}, codec.ClashYAML)
	if err != nil {
		t.Fatal(err)
	}
	trojanWSReality, err := codec.NewNode(map[string]any{
		"name": "trojan-ws-reality", "type": "trojan", "server": "192.0.2.3", "port": 443,
		"password": "secret", "tls": true, "network": "ws",
		"sni": "example.com", "client-fingerprint": "chrome",
		"reality-opts": map[string]any{"public-key": "1234567890123456789012345678901234567890123", "short-id": "abcd1234"},
		"ws-opts":      map[string]any{"path": "/ws"},
	}, codec.ClashYAML)
	if err != nil {
		t.Fatal(err)
	}
	tcpReality, err := codec.NewNode(map[string]any{
		"name": "vless-tcp-reality", "type": "vless", "server": "192.0.2.2", "port": 443,
		"uuid": "00000000-0000-0000-0000-000000000001", "tls": true, "network": "tcp",
		"servername": "example.com", "client-fingerprint": "chrome",
		"reality-opts": map[string]any{"public-key": "1234567890123456789012345678901234567890123", "short-id": "abcd1234"},
	}, codec.ClashYAML)
	if err != nil {
		t.Fatal(err)
	}
	batch, err := OpenBatch(context.Background(), []codec.Node{wsReality, trojanWSReality, tcpReality}, Mihomo)
	if err != nil {
		t.Fatal(err)
	}
	defer batch.Close()
	if _, err := batch.Dialer(wsReality.Key); err == nil || !strings.Contains(err.Error(), "cannot be represented") {
		t.Fatalf("expected mihomo to reject vless+ws+reality, got: %v", err)
	}
	if _, err := batch.Dialer(trojanWSReality.Key); err == nil || !strings.Contains(err.Error(), "cannot be represented") {
		t.Fatalf("expected mihomo to reject trojan+ws+reality, got: %v", err)
	}
	if _, err := batch.Dialer(tcpReality.Key); err != nil {
		t.Fatalf("expected mihomo to accept vless+tcp+reality, got: %v", err)
	}
}

func TestMihomoAcceptsHysteria2JSONFloatHopInterval(t *testing.T) {
	// Simulate nodes.config_json / WebSocket JSON unmarshaling where hop-interval: 30 becomes float64(30).
	hy2Node, err := codec.NewNode(map[string]any{
		"name": "SGP-o1-hy2", "type": "hysteria2", "server": "192.0.2.10", "port": float64(64442),
		"ports": "64442,64450-64499", "hop-interval": float64(30),
		"password": "secret", "obfs": "salamander", "obfs-password": "pw", "sni": "hy2.example.invalid",
	}, codec.ClashYAML)
	if err != nil {
		t.Fatal(err)
	}
	batch, err := OpenBatch(context.Background(), []codec.Node{hy2Node}, Mihomo)
	if err != nil {
		t.Fatal(err)
	}
	defer batch.Close()
	if _, err := batch.Dialer(hy2Node.Key); err != nil {
		t.Fatalf("expected mihomo to initialize hysteria2 with float64 hop-interval, got: %v", err)
	}
}

type noopMihomoTunnel struct {
	mc.Tunnel
}

func (noopMihomoTunnel) HandleTCPConn(conn net.Conn, _ *mc.Metadata) {
	_ = conn.Close()
}

func testSelfSignedPEM(t *testing.T) (certPEM, keyPEM string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	certBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyBytes := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return string(certBytes), string(keyBytes)
}

func mihomoTuicClientRoutines(t *testing.T) int {
	t.Helper()
	var stacks bytes.Buffer
	if err := pprof.Lookup("goroutine").WriteTo(&stacks, 2); err != nil {
		t.Fatal(err)
	}
	text := stacks.String()
	return strings.Count(text, "github.com/metacubex/mihomo/transport/tuic/v5.(*clientImpl).handleMessage") +
		strings.Count(text, "github.com/metacubex/mihomo/transport/tuic/v4.(*clientImpl).handleMessage") +
		strings.Count(text, "github.com/metacubex/quic-go.(*Transport).listen")
}

func TestMihomoTuicClosesUDPSocketAndGoroutines(t *testing.T) {
	certPEM, keyPEM := testSelfSignedPEM(t)
	const testUUID = "11111111-2222-3333-4444-555555555555"
	const testPass = "tuic-test-pass"
	const testToken = "tuic-v4-test-token"

	lis, err := mtuicsrv.New(mlc.TuicServer{
		Enable:      true,
		Listen:      "127.0.0.1:0",
		Users:       map[string]string{testUUID: testPass},
		Token:       []string{testToken},
		Certificate: certPEM,
		PrivateKey:  keyPEM,
		ALPN:        []string{"h3"},
	}, &net.ListenConfig{}, noopMihomoTunnel{})
	if err != nil {
		t.Fatalf("start local tuic server: %v", err)
	}
	defer lis.Close()

	udpAddr, ok := lis.AddrList()[0].(*net.UDPAddr)
	if !ok {
		t.Fatalf("unexpected listener addr type %T", lis.AddrList()[0])
	}

	cases := []struct {
		name   string
		config map[string]any
	}{
		{
			name: "tuic_v5",
			config: map[string]any{
				"name":             "local-tuic-v5",
				"type":             "tuic",
				"server":           "127.0.0.1",
				"port":             udpAddr.Port,
				"uuid":             testUUID,
				"password":         testPass,
				"skip-cert-verify": true,
				"alpn":             []any{"h3"},
			},
		},
		{
			name: "tuic_v4",
			config: map[string]any{
				"name":             "local-tuic-v4",
				"type":             "tuic",
				"server":           "127.0.0.1",
				"port":             udpAddr.Port,
				"token":            testToken,
				"skip-cert-verify": true,
				"alpn":             []any{"h3"},
			},
		},
	}

	// Wait for the local test server's asynchronous Serve() goroutine to initialize
	// its own quic.Transport.listen loop so before/after deltas measure client leaks only.
	initDeadline := time.Now().Add(time.Second)
	for mihomoTuicClientRoutines(t) == 0 && time.Now().Before(initDeadline) {
		time.Sleep(5 * time.Millisecond)
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			before := mihomoTuicClientRoutines(t)
			node, err := codec.NewNode(tc.config, codec.ClashYAML)
			if err != nil {
				t.Fatal(err)
			}
			for range 3 {
				batch, err := OpenBatch(context.Background(), []codec.Node{node}, Mihomo)
				if err != nil {
					t.Fatal(err)
				}
				dialer, err := batch.Dialer(node.Key)
				if err != nil {
					_ = batch.Close()
					t.Fatal(err)
				}
				dialCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				conn, dialErr := dialer(dialCtx, "tcp", "127.0.0.1:80")
				cancel()
				if dialErr != nil {
					_ = batch.Close()
					t.Fatalf("tuic dial failed: %v", dialErr)
				}
				_ = conn.Close()
				if err := batch.Close(); err != nil {
					t.Fatal(err)
				}
			}
			runtime.GC()
			runtime.GC()
			deadline := time.Now().Add(2 * time.Second)
			for mihomoTuicClientRoutines(t) > before && time.Now().Before(deadline) {
				runtime.GC()
				time.Sleep(25 * time.Millisecond)
			}
			if after := mihomoTuicClientRoutines(t); after > before {
				t.Fatalf("mihomo %s leaked handleMessage goroutines after Batch.Close: before=%d after=%d", tc.name, before, after)
			}
		})
	}
}
