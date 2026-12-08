package parser

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter/certificate"
	"github.com/sagernet/sing-box/adapter/endpoint"
	"github.com/sagernet/sing-box/adapter/inbound"
	boxoutbound "github.com/sagernet/sing-box/adapter/outbound"
	boxservice "github.com/sagernet/sing-box/adapter/service"
	"github.com/sagernet/sing-box/dns"
	"github.com/sagernet/sing-box/dns/transport/local"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/anytls"
	"github.com/sagernet/sing-box/protocol/direct"
	boxhttp "github.com/sagernet/sing-box/protocol/http"
	"github.com/sagernet/sing-box/protocol/hysteria"
	"github.com/sagernet/sing-box/protocol/hysteria2"
	"github.com/sagernet/sing-box/protocol/shadowsocks"
	"github.com/sagernet/sing-box/protocol/socks"
	"github.com/sagernet/sing-box/protocol/trojan"
	"github.com/sagernet/sing-box/protocol/tuic"
	"github.com/sagernet/sing-box/protocol/vless"
	"github.com/sagernet/sing-box/protocol/vmess"
	"github.com/sagernet/sing-box/protocol/wireguard"
	"github.com/sagernet/sing-box/transport/sip003"
	boxjson "github.com/sagernet/sing/common/json"
	"onesocks/internal/engine"
	"onesocks/internal/engine/singbox"
)

func TestClashProtocols(t *testing.T) {
	for _, tc := range []struct {
		name, fields, expected string
	}{
		{"SS", "type: ss, cipher: aes-128-gcm, password: secret, udp: true", `{"type":"shadowsocks","method":"aes-128-gcm","password":"secret"}`},
		{"VMess", "type: vmess, uuid: " + testUUID + ", cipher: auto, alterId: '0', xudp: true", `{"type":"vmess","uuid":"` + testUUID + `","security":"auto","alter_id":0,"packet_encoding":"xudp"}`},
		{"VLESS", "type: vless, uuid: " + testUUID + ", udp: false", `{"type":"vless","uuid":"` + testUUID + `","network":"tcp"}`},
		{"Trojan", "type: trojan, password: secret, sni: example.com, skip-cert-verify: true, alpn: [h2, http/1.1]", `{"type":"trojan","password":"secret","tls":{"enabled":true,"server_name":"example.com","insecure":true,"alpn":["h2","http/1.1"]}}`},
		{"Hysteria2", "type: hysteria2, password: secret, obfs: salamander, obfs-password: obfs-secret, up: 20 Mbps, down: 50, sni: example.com", `{"type":"hysteria2","password":"secret","obfs":{"type":"salamander","password":"obfs-secret"},"up_mbps":20,"down_mbps":50,"tls":{"enabled":true,"server_name":"example.com"}}`},
		{"AnyTLS", "type: anytls, password: secret, idle-session-check-interval: 30, idle-session-timeout: 1m, min-idle-session: 2", `{"type":"anytls","password":"secret","min_idle_session":2,"idle_session_check_interval":"30s","idle_session_timeout":"1m","tls":{"enabled":true}}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := "proxies:\n- {name: 节点, server: 127.0.0.1, port: '443', " + tc.fields + "}\n"
			name, got := outbound(t, input)
			var want map[string]any
			if err := json.Unmarshal([]byte(tc.expected), &want); err != nil {
				t.Fatal(err)
			}
			want["server"], want["server_port"] = "127.0.0.1", float64(443)
			if name != "节点" || !reflect.DeepEqual(got, want) {
				t.Fatalf("got %v; want %v", got, want)
			}
			raw, _ := json.Marshal(got)
			client, err := singbox.NewWithOptions(context.Background(), []engine.Node{{ID: "node", Outbound: raw}}, singbox.Options{})
			if err != nil {
				t.Fatalf("actual sing-box rejected translated Clash node: %v", err)
			}
			if err := client.Close(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestClashDocumentFormats(t *testing.T) {
	const node = `{name: "节点 # 01", type: ss, server: example.com, port: 443, cipher: aes-128-gcm, password: "pass:#word"}`
	for name, input := range map[string]string{
		"full config":  "\ufeff# fixture\n---\nmixed-port: 7890\nproxy-groups: [{name: select, type: select, proxies: [节点]}]\nrules: [MATCH,select]\ndns: {nameserver: [https://example.com/dns-query]}\nproxies: [" + node + "]",
		"flow mapping": "{proxies: [" + node + "]}",
		"provider":     "proxies:\n- " + node,
		"base64":       base64.StdEncoding.EncodeToString([]byte("proxies: [" + node + "]")),
		"JSON":         `{"proxies":[{"name":"节点 # 01","type":"ss","server":"example.com","port":443,"cipher":"aes-128-gcm","password":"pass:#word"}]}`,
		"anchors":      "defaults: &defaults {type: ss, server: example.com, port: 443, cipher: aes-128-gcm, password: 'pass:#word'}\nproxies:\n- <<: *defaults\n  name: '节点 # 01'\n",
	} {
		t.Run(name, func(t *testing.T) {
			name, got := outbound(t, input)
			if name != "节点 # 01" || got["password"] != "pass:#word" {
				t.Fatal("YAML name or password changed")
			}
		})
	}
}

func TestClashTLSAndTransports(t *testing.T) {
	_, node := outbound(t, "global-client-fingerprint: firefox\nproxies:\n- type: vless\n  server: example.com\n  port: 443\n  uuid: "+testUUID+"\n  tls: true\n  servername: tls.example.com\n  flow: xtls-rprx-vision\n  reality-opts: {public-key: fixture-key, short-id: '0123'}\n")
	tls := node["tls"].(map[string]any)
	if tls["utls"].(map[string]any)["fingerprint"] != "firefox" || tls["reality"].(map[string]any)["short_id"] != "0123" || tls["server_name"] != "tls.example.com" || node["flow"] != "xtls-rprx-vision" {
		t.Fatal("Reality or global fingerprint lost")
	}
	_, ws := outbound(t, "proxies:\n- {type: vmess, server: example.com, port: 443, uuid: "+testUUID+", network: ws, ws-opts: {path: '/proxy?token=abc&ed=2048', headers: {Host: cdn.example.com, X-Test: fixture}}}")
	transport := ws["transport"].(map[string]any)
	if transport["type"] != "ws" || transport["path"] != "/proxy?token=abc" || transport["max_early_data"] != float64(2048) || transport["early_data_header_name"] != "Sec-WebSocket-Protocol" || transport["headers"].(map[string]any)["Host"] != "cdn.example.com" {
		t.Fatal("WebSocket headers/path/early data lost")
	}
	_, grpc := outbound(t, "proxies:\n- {type: trojan, server: example.com, port: 443, password: secret, network: grpc, grpc-opts: {grpc-service-name: my-service}}")
	if grpc["transport"].(map[string]any)["service_name"] != "my-service" {
		t.Fatal("gRPC service name lost")
	}
}

func TestClashShadowsocksPlugins(t *testing.T) {
	for _, tc := range []struct {
		plugin, options, wantPlugin string
		want                        sip003.Args
	}{
		{"obfs", "{mode: tls, host: cdn.example.com}", "obfs-local", sip003.Args{"obfs": {"tls"}, "obfs-host": {"cdn.example.com"}}},
		{"v2ray-plugin", "{mode: websocket, tls: false, mux: false, host: cdn.example.com, path: '/ws;a=b'}", "v2ray-plugin", sip003.Args{"mode": {"websocket"}, "mux": {"0"}, "host": {"cdn.example.com"}, "path": {"/ws;a=b"}}},
		{"v2ray-plugin", "{tls: true, mux: true}", "v2ray-plugin", sip003.Args{"tls": {"1"}, "mux": {"1"}}},
	} {
		t.Run(tc.plugin+tc.options, func(t *testing.T) {
			_, got := outbound(t, fmt.Sprintf("proxies:\n- {type: ss, server: example.com, port: 443, cipher: aes-128-gcm, password: secret, plugin: %s, plugin-opts: %s, udp-over-tcp: true}", tc.plugin, tc.options))
			options, err := sip003.ParsePluginOptions(got["plugin_opts"].(string))
			if err != nil || got["plugin"] != tc.wantPlugin || !reflect.DeepEqual(options, tc.want) {
				t.Fatalf("incorrect plugin translation: %v, %v", options, err)
			}
			if got["udp_over_tcp"].(map[string]any)["version"] != float64(2) {
				t.Fatal("Clash UoT version default lost")
			}
		})
	}
}

func TestClashUpgradedProtocols(t *testing.T) {
	for _, tc := range []struct {
		name, fields, expected string
		// QUIC protocols are absent from the OneSocks engine registry, so their
		// translations are verified against a test-local sing-box build.
		quic bool
	}{
		{"SOCKS5", "type: socks5, username: alice, password: secret", `{"type":"socks","username":"alice","password":"secret"}`, false},
		{"TUIC", "type: tuic, uuid: " + testUUID + ", password: secret, congestion-controller: bbr, udp-relay-mode: native, reduce-rtt: true, sni: example.com, skip-cert-verify: true, alpn: [h3], disable-sni: true", `{"type":"tuic","uuid":"` + testUUID + `","password":"secret","congestion_control":"bbr","udp_relay_mode":"native","zero_rtt_handshake":true,"tls":{"enabled":true,"server_name":"example.com","insecure":true,"alpn":["h3"],"disable_sni":true}}`, true},
		{"Hysteria", "type: hysteria, auth-str: secret, up: 50 Mbps, down: 100, obfs: p1, mport: '20000-40000', hop-interval: 30, sni: example.com, alpn: [h3]", `{"type":"hysteria","auth_str":"secret","up_mbps":50,"down_mbps":100,"obfs":"p1","server_ports":["20000:40000"],"hop_interval":"30s","tls":{"enabled":true,"server_name":"example.com","alpn":["h3"]}}`, true},
		{"Hysteria2Hopping", "type: hysteria2, password: secret, ports: '20000-40000,50000', hop-interval: 10, obfs: salamander, obfsPassword: obfs-secret", `{"type":"hysteria2","password":"secret","obfs":{"type":"salamander","password":"obfs-secret"},"server_ports":["20000:40000","50000:50000"],"hop_interval":"10s","tls":{"enabled":true}}`, false},
		{"Hysteria2Obfs", "type: hysteria2, password: secret, obfs: Salamander, obfs-password: p2, up: 20", `{"type":"hysteria2","password":"secret","obfs":{"type":"salamander","password":"p2"},"up_mbps":20,"tls":{"enabled":true}}`, false},
		{"TUICUDP", "type: tuic, uuid: " + testUUID + ", password: secret, udp-relay: false, sni: example.com", `{"type":"tuic","uuid":"` + testUUID + `","password":"secret","network":"tcp","tls":{"enabled":true,"server_name":"example.com"}}`, true},
		{"PacketEncoding", "type: vless, uuid: " + testUUID + ", packet-encoding: packetaddr", `{"type":"vless","uuid":"` + testUUID + `","packet_encoding":"packetaddr"}`, false},
		{"H2", "type: vmess, uuid: " + testUUID + ", network: h2, h2-opts: {host: [cdn.example.com], path: /h2}, tls: true, servername: tls.example.com", `{"type":"vmess","uuid":"` + testUUID + `","security":"auto","alter_id":0,"tls":{"enabled":true,"server_name":"tls.example.com"},"transport":{"type":"http","host":["cdn.example.com"],"path":"/h2"}}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := "proxies:\n- {name: 节点, server: 127.0.0.1, port: '443', " + tc.fields + "}\n"
			name, got := outbound(t, input)
			var want map[string]any
			if err := json.Unmarshal([]byte(tc.expected), &want); err != nil {
				t.Fatal(err)
			}
			want["server"], want["server_port"] = "127.0.0.1", float64(443)
			if name != "节点" || !reflect.DeepEqual(got, want) {
				t.Fatalf("got %v; want %v", got, want)
			}
			raw, _ := json.Marshal(got)
			var err error
			if tc.quic {
				err = buildWithQuicKernel(context.Background(), raw)
			} else {
				var client engine.Engine
				client, err = singbox.NewWithOptions(context.Background(), []engine.Node{{ID: "node", Outbound: raw}}, singbox.Options{})
				if err == nil {
					err = client.Close()
				}
			}
			if err != nil {
				t.Fatalf("actual sing-box rejected translated Clash node: %v", err)
			}
		})
	}
}

// buildWithQuicKernel mirrors the engine's sing-box assembly and additionally
// registers the QUIC protocols sing-box ships but the OneSocks build leaves
// out, so translated TUIC and Hysteria nodes are still kernel-verified.
func buildWithQuicKernel(ctx context.Context, raw []byte) error {
	in := inbound.NewRegistry()
	shadowsocks.RegisterInbound(in)
	trojan.RegisterInbound(in)
	vless.RegisterInbound(in)
	vmess.RegisterInbound(in)
	hysteria2.RegisterInbound(in)
	anytls.RegisterInbound(in)
	boxhttp.RegisterInbound(in)
	socks.RegisterInbound(in)
	out := boxoutbound.NewRegistry()
	direct.RegisterOutbound(out)
	boxhttp.RegisterOutbound(out)
	socks.RegisterOutbound(out)
	shadowsocks.RegisterOutbound(out)
	trojan.RegisterOutbound(out)
	vless.RegisterOutbound(out)
	vmess.RegisterOutbound(out)
	hysteria2.RegisterOutbound(out)
	anytls.RegisterOutbound(out)
	tuic.RegisterOutbound(out)
	hysteria.RegisterOutbound(out)
	endpoints := endpoint.NewRegistry()
	wireguard.RegisterEndpoint(endpoints)
	dnsRegistry := dns.NewTransportRegistry()
	local.RegisterTransport(dnsRegistry)
	ctx = box.Context(ctx, in, out, endpoints, dnsRegistry, boxservice.NewRegistry(), certificate.NewRegistry())
	tagged := map[string]any{}
	if err := json.Unmarshal(raw, &tagged); err != nil {
		return err
	}
	// The engine tags every outbound; do the same before decoding.
	tagged["tag"] = "node"
	document := map[string]any{
		"log":       map[string]any{"disabled": true},
		"dns":       map[string]any{"servers": []any{map[string]any{"type": "local", "tag": "bootstrap"}}},
		"route":     map[string]any{"default_domain_resolver": "bootstrap"},
		"outbounds": []any{tagged},
	}
	data, err := json.Marshal(document)
	if err != nil {
		return err
	}
	var options option.Options
	if err := boxjson.UnmarshalContext(ctx, data, &options); err != nil {
		return err
	}
	instance, err := box.New(box.Options{Context: ctx, Options: options})
	if err != nil {
		return err
	}
	if err := instance.Start(); err != nil {
		_ = instance.Close()
		return err
	}
	return instance.Close()
}

func TestClashNamedRejections(t *testing.T) {
	for _, tc := range []struct {
		name, fields, message string
	}{
		{"SOCKS TLS", "type: socks5, username: alice, password: secret, tls: true", "sing-box socks outbound has no TLS option"},
		{"TUIC token", "type: tuic, token: DO-NOT-LEAK", "tuic v4 token authentication is not supported"},
		{"TUIC congestion", "type: tuic, uuid: " + testUUID + ", password: secret, congestion_control: abusive", "congestion controller"},
		{"TUIC relay mode", "type: tuic, uuid: " + testUUID + ", password: secret, udp-relay-mode: broadcast", "UDP relay mode"},
		{"Hysteria protocol", "type: hysteria, auth-str: secret, protocol: faketcp", "protocol must be udp"},
		{"Hysteria2 obfs", "type: hysteria2, password: secret, obfs: SECRET-obfs-name", "unsupported Clash Hysteria2 obfuscation"},
		{"Unknown option", "type: ss, cipher: aes-128-gcm, password: good, frobnicate: DO-NOT-LEAK", `unsupported Clash proxy option "frobnicate"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := "proxies:\n- {name: broken, server: example.com, port: 443, " + tc.fields + "}\n- {type: ss, server: example.com, port: 443, cipher: aes-128-gcm, password: good}\n"
			result, err := Parse([]byte(input))
			if err != nil || len(result.Nodes) != 1 {
				t.Fatalf("expected one surviving node, got err=%v nodes=%d", err, len(result.Nodes))
			}
			joined := strings.Join(result.Warnings, " ")
			if !strings.Contains(joined, tc.message) {
				t.Fatalf("diagnostic %q does not name the problem", joined)
			}
			if strings.Contains(joined, "DO-NOT-LEAK") || strings.Contains(joined, "SECRET-obfs-name") || strings.Contains(joined, "abusive") {
				t.Fatal("diagnostic echoed source values")
			}
		})
	}
}

func TestClashIgnoredOptions(t *testing.T) {
	node := "type: ss, server: example.com, port: 443, cipher: aes-128-gcm, password: good"
	obfsPlugin := "plugin: obfs, plugin-opts: {mode: tls}"
	result, err := Parse([]byte("proxies:\n- {" + node + ", smux: {enabled: true}}\n- {" + node + ", smux-opts: {max-streams: 8}}\n- {" + node + ", smux: {enabled: true}, tls: true}\n- {" + node + ", " + obfsPlugin + ", tls: true}\n"))
	if err != nil || len(result.Nodes) != 4 {
		t.Fatalf("ignored options must not reject nodes: nodes=%d err=%v", len(result.Nodes), err)
	}
	joined := strings.Join(result.Warnings, " ")
	for _, expect := range []string{`"smux" on 2 proxies`, `"smux-opts" on 1 proxies`, `"tls" on 2 proxies`} {
		if !strings.Contains(joined, "ignored Clash proxy option "+expect) {
			t.Fatalf("missing aggregated warning for %s: %v", expect, result.Warnings)
		}
	}
}

func TestClashShadowsocksTLSPluginFolding(t *testing.T) {
	for name, input := range map[string]string{
		"with plugin opts":    "proxies:\n- {type: ss, server: example.com, port: 443, cipher: aes-128-gcm, password: secret, tls: true, plugin: v2ray-plugin, plugin-opts: {mode: websocket, host: cdn.example.com}}",
		"without plugin opts": "proxies:\n- {type: ss, server: example.com, port: 443, cipher: aes-128-gcm, password: secret, tls: true, plugin: v2ray-plugin}",
	} {
		t.Run(name, func(t *testing.T) {
			_, got := outbound(t, input)
			options, err := sip003.ParsePluginOptions(got["plugin_opts"].(string))
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(options["tls"], []string{"1"}) || !reflect.DeepEqual(options["mux"], []string{"0"}) {
				t.Fatalf("proxy-level tls was not folded into v2ray-plugin opts: %v", options)
			}
		})
	}
}

func TestClashRealitySpiderXTolerated(t *testing.T) {
	_, node := outbound(t, "proxies:\n- {type: vless, server: example.com, port: 443, uuid: "+testUUID+", tls: true, reality-opts: {public-key: fixture-key, short-id: '0123', spider-x: https://example.com/_x}}\n")
	if node["tls"].(map[string]any)["reality"].(map[string]any)["public_key"] != "fixture-key" {
		t.Fatal("Reality options lost alongside spider-x")
	}
}

func TestClashMixedInvalidNodesAndSafeDiagnostics(t *testing.T) {
	for _, fields := range []string{
		"type: ssr", "port: 443.5", "port: 65536", "port: DO-NOT-LEAK", "password: [DO-NOT-LEAK]",
		"dialer-proxy: DO-NOT-LEAK", "network: xhttp", "fingerprint: DO-NOT-LEAK", "token: DO-NOT-LEAK",
		"network: ws, ws-opts: {v2ray-http-upgrade-fast-open: true}",
		"plugin: v2ray-plugin, plugin-opts: {cert: /DO-NOT-LEAK}",
	} {
		t.Run(fields, func(t *testing.T) {
			input := "defaults: &defaults {type: ss, server: example.com, port: 443, cipher: aes-128-gcm, password: DO-NOT-LEAK}\nproxies:\n- <<: *defaults\n  " + strings.ReplaceAll(fields, ", ", "\n  ") + "\n- {type: ss, server: example.com, port: 443, cipher: aes-128-gcm, password: good}\n"
			result, err := Parse([]byte(input))
			if err != nil || len(result.Nodes) != 1 || len(result.Warnings) != 1 {
				t.Fatalf("result count=%d, warnings=%v, error=%v", len(result.Nodes), result.Warnings, err)
			}
			if strings.Contains(strings.Join(result.Warnings, ""), "DO-NOT-LEAK") {
				t.Fatal("diagnostic leaked source credentials")
			}
		})
	}
}

func TestClashRejectsMalformedDocuments(t *testing.T) {
	for _, input := range []string{
		"proxies: []", "proxies: {}", "proxies: [DO-NOT-LEAK]", "proxies: [\nDO-NOT-LEAK", "proxies: []\nproxies: []",
		"proxies: []\n---\nproxies: []", "defaults: &loop {nested: *loop}\nproxies: [*loop]",
		"proxy-providers: {remote: {url: https://example.com/DO-NOT-LEAK}}",
	} {
		result, err := Parse([]byte(input))
		if err == nil || len(result.Nodes) > 0 {
			t.Fatal("accepted malformed Clash document")
		}
		if strings.Contains(err.Error()+strings.Join(result.Warnings, ""), "DO-NOT-LEAK") {
			t.Fatal("YAML diagnostics leaked source")
		}
	}
}

func TestClashHTTPAndSnellCredentials(t *testing.T) {
	result, err := Parse([]byte("proxies:\n- {type: http, name: h, server: example.com, port: 8080, username: u, password: p}\n- {type: snell, name: s, server: example.com, port: 6160, psk: secret, obfs: http, obfs-host: cdn.example.com}\n- {type: snell, name: s6, server: example.com, port: 6160, psk: secret, version: 6}"))
	if err != nil || len(result.Nodes) != 3 {
		t.Fatalf("nodes=%d err=%v warnings=%v", len(result.Nodes), err, result.Warnings)
	}
	if result.Nodes[0].Name != "h" {
		var got map[string]any
		if json.Unmarshal(result.Nodes[0].Outbound, &got) != nil || got["username"] != "u" || got["password"] != "p" {
			t.Fatalf("HTTP credentials lost: %s", result.Nodes[0].Outbound)
		}
	}
	var snell map[string]any
	if json.Unmarshal(result.Nodes[1].Outbound, &snell) != nil || snell["psk"] != "secret" || snell["version"] != float64(4) || snell["obfs_mode"] != "http" || snell["obfs_host"] != "cdn.example.com" {
		t.Fatalf("snell v4 mapping wrong: %s", result.Nodes[1].Outbound)
	}
	if json.Unmarshal(result.Nodes[2].Outbound, &snell) != nil || snell["version"] != float64(6) {
		t.Fatalf("snell v6 mapping wrong: %s", result.Nodes[2].Outbound)
	}
	client, err := singbox.NewWithOptions(context.Background(), []engine.Node{
		{ID: "s", Outbound: result.Nodes[1].Outbound},
		{ID: "s6", Outbound: result.Nodes[2].Outbound},
	}, singbox.Options{})
	if err != nil {
		t.Fatalf("kernel rejected snell nodes: %v", err)
	}
	if err := client.Close(); err != nil {
		t.Fatal(err)
	}
	if result, err := Parse([]byte("proxies:\n- {type: snell, name: bad, server: example.com, port: 6160, psk: secret, version: 5}")); err == nil || !strings.Contains(strings.Join(result.Warnings, " "), "4 or 6") {
		t.Fatalf("expected named rejection of unsupported snell version, got %v %v", err, result.Warnings)
	}
}
