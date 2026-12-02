package codec

import (
	"fmt"
	"strings"
)

// keySet is an immutable precompiled allowlist of config field names,
// unifying Clash, sing-box, and URI field validation without per-call string scanning.
type keySet map[string]struct{}

func makeKeySet(groups ...string) keySet {
	set := make(keySet)
	for _, group := range groups {
		for _, field := range strings.Fields(group) {
			set[field] = struct{}{}
		}
	}
	return set
}

func (k keySet) has(field string) bool {
	_, ok := k[field]
	return ok
}

func (k keySet) checkMap(m map[string]any, errFor func(field string) error) error {
	for field, value := range m {
		if _, ok := k[field]; !ok && !emptyScalar(value) {
			return errFor(field)
		}
	}
	return nil
}

// Precompiled field allowlists for Clash -> sing-box conversion.
var (
	clashBaseFields          = "name type server port password dialer-proxy udp tfo mptcp hidden"
	clashAllowedFieldsByType = map[string]keySet{
		"direct":    makeKeySet(clashBaseFields),
		"http":      makeKeySet(clashBaseFields, "username tls skip-cert-verify servername sni alpn client-fingerprint disable-sni reality-opts ech-opts"),
		"socks5":    makeKeySet(clashBaseFields, "username tls skip-cert-verify servername sni alpn client-fingerprint disable-sni reality-opts ech-opts"),
		"ss":        makeKeySet(clashBaseFields, "cipher udp-over-tcp udp-over-tcp-version plugin plugin-opts client-fingerprint smux"),
		"vmess":     makeKeySet(clashBaseFields, "uuid alterId cipher global-padding authenticated-length packet-encoding packet_encoding network ws-opts ws-headers grpc-opts h2-opts http-opts tls skip-cert-verify servername sni alpn client-fingerprint disable-sni reality-opts ech-opts smux"),
		"vless":     makeKeySet(clashBaseFields, "uuid flow encryption packet-encoding packet_encoding network ws-opts ws-headers grpc-opts h2-opts http-opts tls skip-cert-verify servername sni alpn client-fingerprint disable-sni reality-opts ech-opts smux"),
		"trojan":    makeKeySet(clashBaseFields, "network ws-opts ws-headers grpc-opts h2-opts http-opts tls skip-cert-verify servername sni alpn client-fingerprint disable-sni reality-opts ech-opts smux"),
		"hysteria":  makeKeySet(clashBaseFields, "ports hop-interval up down auth-str auth_str ca-str ca_str protocol obfs recv-window recv_window recv-window-conn recv_window_conn disable_mtu_discovery tls skip-cert-verify servername sni alpn client-fingerprint disable-sni reality-opts ech-opts"),
		"hysteria2": makeKeySet(clashBaseFields, "ports hop-interval up down obfs obfs-password tls skip-cert-verify servername sni alpn client-fingerprint disable-sni reality-opts ech-opts"),
		"tuic":      makeKeySet(clashBaseFields, "uuid ip congestion-controller udp-relay-mode udp-over-stream reduce-rtt heartbeat-interval tls skip-cert-verify servername sni alpn client-fingerprint disable-sni reality-opts ech-opts"),
		"anytls":    makeKeySet(clashBaseFields, "idle-session-check-interval idle-session-timeout min-idle-session tls skip-cert-verify servername sni alpn client-fingerprint disable-sni reality-opts ech-opts"),
		"wireguard": makeKeySet(clashBaseFields, "ip ipv6 public-key pre-shared-key private-key reserved peers mtu"),
		"snell":     makeKeySet(clashBaseFields, "psk version reuse obfs-opts"),
		"ssh":       makeKeySet(clashBaseFields, "username private-key private-key-passphrase host-key host-key-algorithms client-version"),
		"naive":     makeKeySet(clashBaseFields, "username tls skip-cert-verify servername sni quic quic-congestion-control udp-over-tcp insecure-concurrency stream-receive-window quic-session-receive-window extra-headers ech-opts"),
	}

	clashSubKeySets = map[string]keySet{
		"snell.obfs-opts":   makeKeySet("mode host"),
		"reality-opts":      makeKeySet("public-key short-id support-x25519mlkem768"),
		"ech-opts":          makeKeySet("enable config query-server-name"),
		"smux":              makeKeySet("enabled protocol max-connections min-streams max-streams padding brutal-opts"),
		"smux.brutal-opts":  makeKeySet("enabled up down"),
		"ws-opts":           makeKeySet("path headers max-early-data early-data-header-name v2ray-http-upgrade v2ray-http-upgrade-fast-open"),
		"grpc-opts":         makeKeySet("grpc-service-name"),
		"h2-opts":           makeKeySet("host path"),
		"http-opts":         makeKeySet("headers method path"),
		"plugin-opts.stls":  makeKeySet("host password version alpn skip-cert-verify"),
		"plugin-opts.obfs":  makeKeySet("mode host"),
		"plugin-opts.v2ray": makeKeySet("mode tls host path mux"),
		"wireguard.peers":   makeKeySet("server port public-key pre-shared-key allowed-ips allowed_ips reserved"),
	}
)

// Precompiled field allowlists for sing-box -> Clash conversion.
var (
	singBoxSubKeySets = map[string]keySet{
		"obfs":               makeKeySet("type password"),
		"udp_over_tcp":       makeKeySet("enabled version"),
		"tls.utls":           makeKeySet("enabled fingerprint"),
		"tls.reality":        makeKeySet("enabled public_key short_id"),
		"tls.ech":            makeKeySet("enabled config query_server_name"),
		"transport.httpup":   makeKeySet("type host path headers"),
		"transport.grpc":     makeKeySet("type service_name"),
		"transport.http":     makeKeySet("type host path method headers"),
		"multiplex":          makeKeySet("enabled protocol max_connections min_streams max_streams padding brutal"),
		"multiplex.brutal":   makeKeySet("enabled up_mbps down_mbps"),
		"shadowsocks":        makeKeySet("type tag method password udp_over_tcp multiplex network detour"),
		"shadowtls":          makeKeySet("type tag server server_port version password tls tcp_fast_open tcp_multi_path detour"),
		"shadowtls.tls":      makeKeySet("enabled server_name alpn insecure utls"),
		"shadowtls.tls.utls": makeKeySet("enabled fingerprint"),
	}

	singBoxTLSFieldMap = map[string]string{
		"enabled":     "tls",
		"server_name": "servername",
		"insecure":    "skip-cert-verify",
		"alpn":        "alpn",
		"disable_sni": "disable-sni",
	}

	singBoxWSFieldMap = map[string]string{
		"path":                   "path",
		"headers":                "headers",
		"max_early_data":         "max-early-data",
		"early_data_header_name": "early-data-header-name",
	}

	singBoxWGPeerFieldMap = map[string]string{
		"address":        "server",
		"port":           "port",
		"public_key":     "public-key",
		"pre_shared_key": "pre-shared-key",
		"allowed_ips":    "allowed-ips",
		"reserved":       "reserved",
	}

	clashSimpleProxyTypes = map[string]string{
		"http":   "http",
		"socks5": "socks",
	}
)

// Precompiled allowlists and lookup tables for URI decode/encode.
var (
	uriSchemeAliases = map[string]string{
		"hy":         "hysteria",
		"hy2":        "hysteria2",
		"trojan-go":  "trojan",
		"mieru":      "mierus",
		"socks5+tls": "socks",
	}

	uriLegacyQueryAliases = map[string]string{
		"servername":             "sni",
		"peer":                   "sni",
		"max_early_data":         "ed",
		"early_data_header_name": "eh",
	}

	uriSSRDecodeQueryFields = map[string]string{
		"remarks":    "name",
		"obfsparam":  "obfs-param",
		"protoparam": "protocol-param",
	}

	uriSSREncodeQueryFields = map[string]string{
		"obfs-param":     "obfsparam",
		"protocol-param": "protoparam",
	}

	uriHy2QueryMap = map[string]string{
		"ports":         "mport",
		"up":            "up",
		"down":          "down",
		"obfs":          "obfs",
		"obfs-password": "obfs-password",
		"hop-interval":  "hop-interval",
	}

	uriHyQueryMap = map[string]string{
		"protocol":  "protocol",
		"sni":       "peer",
		"fast-open": "fastopen",
	}

	uriCommonQueryFields    = "remarks sni alpn fp insecure allowInsecure"
	uriQueryAllowedByScheme = map[string]keySet{
		"http":      makeKeySet(uriCommonQueryFields),
		"https":     makeKeySet(uriCommonQueryFields),
		"socks":     makeKeySet(uriCommonQueryFields),
		"socks5":    makeKeySet(uriCommonQueryFields),
		"socks5h":   makeKeySet(uriCommonQueryFields),
		"ss":        makeKeySet(uriCommonQueryFields, "plugin uot udp-over-tcp"),
		"vless":     makeKeySet(uriCommonQueryFields, "encryption flow packetEncoding security pbk sid support-x25519mlkem768 pcs type headerType path host serviceName grpcUserAgent authority method ed eh mode extra x_padding_bytes"),
		"trojan":    makeKeySet(uriCommonQueryFields, "security pbk sid pcs type headerType path host serviceName grpcUserAgent authority method ed eh mode extra x_padding_bytes"),
		"hysteria":  makeKeySet(uriCommonQueryFields, "peer auth auth_str obfs obfsParam protocol up down upmbps downmbps fastopen"),
		"hysteria2": makeKeySet(uriCommonQueryFields, "auth obfs obfs-password mport ports up down hop-interval pinSHA256 security"),
		"tuic":      makeKeySet(uriCommonQueryFields, "congestion_control udp_relay_mode disable_sni"),
		"anytls":    makeKeySet(uriCommonQueryFields, "hpkp security type"),
		"mierus":    makeKeySet(uriCommonQueryFields, "port protocol multiplexing handshake-mode traffic-pattern profile"),
		"wireguard": makeKeySet(uriCommonQueryFields, "privatekey publickey public-key address mtu reserved"),
		"wg":        makeKeySet(uriCommonQueryFields, "privatekey publickey public-key address mtu reserved"),
	}
	uriDefaultQueryAllowed = makeKeySet(uriCommonQueryFields)

	uriPluginFieldSets = map[string]keySet{
		"obfs":         makeKeySet("mode host"),
		"v2ray-plugin": makeKeySet("mode host path tls mux skip-cert-verify"),
		"gost-plugin":  makeKeySet("mode host path tls mux skip-cert-verify"),
		"shadow-tls":   makeKeySet("host password version alpn skip-cert-verify"),
	}

	uriEncodeBase         = "name type server port hidden"
	uriEncodeTLS          = "tls sni servername alpn skip-cert-verify client-fingerprint fingerprint"
	uriEncodeTransport    = "network ws-opts grpc-opts http-opts h2-opts xhttp-opts"
	uriEncodeFieldsByType = map[string]keySet{
		"http":      makeKeySet(uriEncodeBase, "username password", uriEncodeTLS),
		"socks5":    makeKeySet(uriEncodeBase, "username password", uriEncodeTLS),
		"ss":        makeKeySet(uriEncodeBase, "cipher password plugin plugin-opts client-fingerprint"),
		"vmess":     makeKeySet(uriEncodeBase, "uuid cipher alterId", uriEncodeTLS, uriEncodeTransport),
		"trojan":    makeKeySet(uriEncodeBase, "password reality-opts", uriEncodeTLS, uriEncodeTransport),
		"vless":     makeKeySet(uriEncodeBase, "uuid flow encryption xudp packet-addr packet-encoding reality-opts", uriEncodeTLS, uriEncodeTransport),
		"wireguard": makeKeySet(uriEncodeBase, "ip ipv6 public-key private-key mtu reserved"),
		"hysteria":  makeKeySet(uriEncodeBase, "auth-str up down obfs protocol fast-open", uriEncodeTLS),
		"hysteria2": makeKeySet(uriEncodeBase, "password ports up down obfs obfs-password hop-interval", uriEncodeTLS),
		"tuic":      makeKeySet(uriEncodeBase, "uuid password congestion-controller udp-relay-mode", uriEncodeTLS),
		"anytls":    makeKeySet(uriEncodeBase, "password", uriEncodeTLS),
	}

	uriLegacyEncodeFieldsByType = map[string]keySet{
		"ssr":   makeKeySet("name type server port udp password hidden cipher protocol obfs protocol-param obfs-param"),
		"mieru": makeKeySet("name type server port udp password hidden username transport port-range multiplexing handshake-mode traffic-pattern"),
	}

	uriSubKeySets = map[string]keySet{
		"reality-opts":     makeKeySet("public-key short-id"),
		"reality-settings": makeKeySet("publicKey shortId"),
		"ws-opts":          makeKeySet("path headers v2ray-http-upgrade max-early-data early-data-header-name v2ray-http-upgrade-fast-open"),
		"headers.host":     makeKeySet("Host"),
		"grpc-opts":        makeKeySet("grpc-service-name grpc-user-agent"),
		"http-opts":        makeKeySet("path headers method"),
		"h2-opts":          makeKeySet("path host"),
	}
)

func checkKeySet(m map[string]any, allowed keySet, errFor func(field string) error) error {
	return allowed.checkMap(m, errFor)
}

func checkClashSubKeys(m map[string]any, allowed keySet, scope string) error {
	return allowed.checkMap(m, func(k string) error {
		return fmt.Errorf("Clash field \"%s.%s\" cannot be represented in sing-box", scope, k)
	})
}

func checkSingBoxSubKeys(m map[string]any, allowed keySet, scope string) error {
	return allowed.checkMap(m, func(k string) error {
		return fmt.Errorf("unmapped %s field %s", scope, k)
	})
}

func checkURISubKeys(m map[string]any, allowed keySet) error {
	return allowed.checkMap(m, func(field string) error {
		return fmt.Errorf("URI cannot preserve field %q", field)
	})
}
