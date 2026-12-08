package parser

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/url"
	"reflect"
	"strings"
	"testing"

	"onesocks/internal/engine"
	"onesocks/internal/engine/singbox"
)

const testUUID = "11111111-2222-4333-8444-555555555555"

func outbound(t *testing.T, input string) (string, map[string]any) {
	t.Helper()
	r, err := Parse([]byte(input))
	if err != nil {
		t.Fatalf("Parse: %v (%v)", err, r.Warnings)
	}
	if len(r.Nodes) != 1 || len(r.Warnings) != 0 {
		t.Fatalf("nodes=%d warnings=%v", len(r.Nodes), r.Warnings)
	}
	var obj map[string]any
	if err := json.Unmarshal(r.Nodes[0].Outbound, &obj); err != nil {
		t.Fatal(err)
	}
	if obj["tag"] != nil || obj["name"] != nil {
		t.Fatal("display name leaked into connection identity")
	}
	return r.Nodes[0].Name, obj
}

func TestShadowsocksShareForms(t *testing.T) {
	credential := base64.RawURLEncoding.EncodeToString([]byte("aes-128-gcm:secret:with:colons"))
	legacy := base64.StdEncoding.EncodeToString([]byte("aes-128-gcm:secret:with:colons@[::1]:8388"))
	for name, input := range map[string]string{
		"SIP002":    "ss://" + credential + "@[::1]:8388#%E9%A6%99%E6%B8%AF",
		"legacy":    "ss://" + legacy + "#%E9%A6%99%E6%B8%AF",
		"plaintext": "ss://aes-128-gcm:secret%3Awith%3Acolons@[::1]:8388#%E9%A6%99%E6%B8%AF",
	} {
		t.Run(name, func(t *testing.T) {
			n, obj := outbound(t, input)
			if n != "香港" || obj["password"] != "secret:with:colons" || obj["server"] != "::1" || obj["server_port"] != float64(8388) {
				t.Fatalf("unexpected result: name=%q obj=%v", n, obj)
			}
		})
	}
}

func TestBase64SubscriptionVariants(t *testing.T) {
	document := "# comments\r\nvless://" + testUUID + "@example.com:443?security=tls&sni=example.com#A\r\n"
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		_, obj := outbound(t, enc.EncodeToString([]byte(document)))
		if obj["type"] != "vless" {
			t.Fatalf("wrong protocol %v", obj)
		}
	}
}

func TestSubscriptionBeyondFormerNodeLimit(t *testing.T) {
	uri := "trojan://fixture@example.com:443#node"
	for format, data := range map[string]string{
		"URI":  strings.Repeat(uri+"\n", 10001),
		"JSON": `{"outbounds":[` + strings.TrimSuffix(strings.Repeat(`{"type":"trojan","tag":"node","server":"example.com","server_port":443,"password":"fixture"},`, 10001), ",") + `]}`,
	} {
		t.Run(format, func(t *testing.T) {
			result, err := Parse([]byte(data))
			if err != nil || len(result.Nodes) != 10001 {
				t.Fatalf("parsed %d nodes, error=%v", len(result.Nodes), err)
			}
		})
	}
}

func TestRealityAndTransports(t *testing.T) {
	_, obj := outbound(t, "vless://"+testUUID+"@example.com:443?security=reality&sni=example.com&fp=chrome&pbk=public-key&sid=abcd&flow=xtls-rprx-vision#R")
	tls := obj["tls"].(map[string]any)
	reality := tls["reality"].(map[string]any)
	if reality["public_key"] != "public-key" || reality["short_id"] != "abcd" || obj["flow"] != "xtls-rprx-vision" {
		t.Fatal("Reality fields were lost")
	}
	_, ws := outbound(t, "trojan://password@example.com:443?type=ws&host=cdn.example.com&path=%2Fsocket&allowInsecure=1#WS")
	transport := ws["transport"].(map[string]any)
	if transport["path"] != "/socket" || transport["headers"].(map[string]any)["Host"] != "cdn.example.com" || ws["tls"].(map[string]any)["insecure"] != true {
		t.Fatal("WebSocket/TLS fields were lost")
	}
	_, grpc := outbound(t, "vless://"+testUUID+"@example.com:443?security=tls&type=grpc&serviceName=proxy&mode=gun#GRPC")
	if grpc["transport"].(map[string]any)["service_name"] != "proxy" {
		t.Fatal("gRPC service name lost")
	}
}

func TestVMessAndHysteria2(t *testing.T) {
	vmess := fmt.Sprintf(`{"v":"2","ps":"VM","add":"example.com","port":"443","id":%q,"aid":"0","net":"ws","type":"none","host":"cdn.example.com","path":"/ws","tls":"tls","sni":"example.com","scy":"auto","provider_info":"ignored"}`, testUUID)
	name, obj := outbound(t, "vmess://"+base64.StdEncoding.EncodeToString([]byte(vmess)))
	if name != "VM" || obj["security"] != "auto" || obj["alter_id"] != float64(0) || obj["transport"].(map[string]any)["type"] != "ws" {
		t.Fatalf("unexpected VMess config %v", obj)
	}
	_, hy2 := outbound(t, "hy2://user:pass@example.com:8443?obfs=salamander&obfs-password=obfs-secret&sni=example.com#HY2")
	if hy2["password"] != "user" || hy2["obfs"].(map[string]any)["password"] != "obfs-secret" {
		t.Fatal("Hysteria2 authentication/obfuscation lost")
	}
}

func TestSingboxJSONIndependentOutbounds(t *testing.T) {
	input := fmt.Sprintf(`{"outbounds":[{"type":"vless","tag":"HK","server":"example.com","server_port":443,"uuid":%q,"tls":{"enabled":true}},{"type":"direct","tag":"direct"},{"type":"trojan","tag":"chain","server":"example.com","server_port":443,"password":"DONOTLEAK","detour":"other","tls":{"enabled":true}}]}`, testUUID)
	r, err := Parse([]byte(input))
	if err != nil || len(r.Nodes) != 1 || len(r.Warnings) != 2 || r.Nodes[0].Name != "HK" {
		t.Fatalf("result=%+v err=%v", r, err)
	}
	if strings.Contains(string(r.Nodes[0].Outbound), "tag") {
		t.Fatal("tag retained in node config")
	}
	if strings.Contains(strings.Join(r.Warnings, ""), "DONOTLEAK") {
		t.Fatal("credentials leaked")
	}
}

func TestRejectMalformedOrUnsafeNode(t *testing.T) {
	for _, input := range []string{
		"vless://" + testUUID + "@example.com:443?security=tls&type=quic",
		"vless://" + testUUID + ":password@example.com:443",
		`{"outbounds":[{"type":"trojan","server":"example.com","server_port":443,"password":"DO-NOT-LEAK","tls":{"enabled":true,"client_key_path":"/sensitive"}}]}`,
	} {
		t.Run(fmt.Sprintf("case-%d", len(input)), func(t *testing.T) {
			r, err := Parse([]byte(input))
			if err == nil || len(r.Nodes) != 0 {
				t.Fatalf("accepted unsupported node, warnings=%v", r.Warnings)
			}
			if strings.Contains(err.Error()+strings.Join(r.Warnings, ""), "DO-NOT-LEAK") {
				t.Fatal("diagnostic leaked credentials")
			}
		})
	}
}

func TestEmptyAndMalformedDocuments(t *testing.T) {
	for _, data := range []string{"", "\n # only comment\n", "<html>upstream error</html>", "{bad-json}", "proxies: []", `{"outbounds":[]}`, "c29tZSB0ZXh0"} {
		if _, err := Parse([]byte(data)); err == nil {
			t.Errorf("accepted %q", data)
		}
	}
}

func TestMixedSingboxOutboundsPreserveProxyConfiguration(t *testing.T) {
	outbounds := []map[string]any{
		{"type": "selector", "tag": "fixture-selector"},
		{"type": "urltest", "tag": "fixture-urltest"},
		{"type": "direct", "tag": "fixture-direct"},
		{"type": "block", "tag": "fixture-block"},
		{
			"type": "shadowsocks", "tag": "fixture-ss", "server": "ss.example.test", "server_port": 443,
			"method": "chacha20-ietf-poly1305", "password": "fixture-password", "plugin": "obfs-local", "plugin_opts": "obfs=tls;obfs-host=cdn.example.test",
			"udp_over_tcp": true, "domain_resolver": "fixture-provider-dns",
		},
		{
			"type": "anytls", "tag": "fixture-anytls", "server": "anytls.example.test", "server_port": 443, "password": "fixture-password",
			"domain_resolver": "fixture-provider-dns", "idle_session_check_interval": "30s", "idle_session_timeout": "30s", "min_idle_session": 0,
			"tls": map[string]any{"enabled": true, "server_name": "tls.example.test", "utls": map[string]any{"enabled": true, "fingerprint": "chrome"}, "alpn": []string{"h2", "http/1.1"}},
		},
	}
	raw, _ := json.Marshal(map[string]any{"dns": map[string]any{"servers": []any{map[string]any{"tag": "fixture-provider-dns", "type": "https", "server": "dns.example.test"}}}, "outbounds": outbounds})
	result, err := Parse(raw)
	if err != nil {
		t.Fatalf("mixed outbounds document: %v", err)
	}
	if len(result.Nodes) != 2 {
		t.Fatalf("supported %d nodes, want 2; warnings=%v", len(result.Nodes), result.Warnings)
	}
	counts := make(map[string]int)
	for _, node := range result.Nodes {
		var obj map[string]any
		if err := json.Unmarshal(node.Outbound, &obj); err != nil {
			t.Fatal(err)
		}
		counts[text(obj["type"])]++
		if obj["domain_resolver"] != "bootstrap" {
			t.Fatal("source DNS reference was not adapted")
		}
		if obj["type"] == "shadowsocks" && (obj["plugin"] != "obfs-local" || obj["plugin_opts"] != "obfs=tls;obfs-host=cdn.example.test" || obj["udp_over_tcp"] != true) {
			t.Fatal("SS plugin or UoT configuration was lost")
		}
		if obj["type"] == "anytls" && (obj["idle_session_timeout"] != "30s" || obj["min_idle_session"] != float64(0) || obj["tls"].(map[string]any)["utls"] == nil) {
			t.Fatal("AnyTLS session/TLS configuration was lost")
		}
	}
	if counts["shadowsocks"] != 1 || counts["anytls"] != 1 {
		t.Fatalf("protocol counts=%v", counts)
	}
	if len(result.Warnings) != 5 || !strings.Contains(result.Warnings[len(result.Warnings)-1], "2 nodes") {
		t.Fatalf("missing DNS adaptation notice or ignored-outbound diagnostics: %v", result.Warnings)
	}
}

func TestDomainResolverAdaptationPreservesPolicy(t *testing.T) {
	for _, reference := range []string{`"source-resolver"`, `{"server":"source-resolver","strategy":"prefer_ipv4","timeout":"7s","disable_cache":true,"disable_optimistic_cache":true,"rewrite_ttl":60,"client_subnet":"192.0.2.0/24"}`} {
		raw := fmt.Sprintf(`{"type":"trojan","tag":"fixture","server":"example.test","server_port":443,"password":"fixture-password","tls":{"enabled":true},"domain_resolver":%s}`, reference)
		result, err := Parse([]byte(raw))
		if err != nil || len(result.Nodes) != 1 || len(result.Warnings) != 1 {
			t.Fatalf("result=%+v err=%v", result, err)
		}
		var obj map[string]any
		json.Unmarshal(result.Nodes[0].Outbound, &obj)
		if policy, ok := obj["domain_resolver"].(map[string]any); ok {
			if policy["server"] != "bootstrap" || policy["strategy"] != "prefer_ipv4" || policy["timeout"] != "7s" || policy["rewrite_ttl"] != float64(60) || policy["client_subnet"] != "192.0.2.0/24" || policy["disable_cache"] != true || policy["disable_optimistic_cache"] != true {
				t.Fatal("DNS resolution policy was lost")
			}
		} else if obj["domain_resolver"] != "bootstrap" {
			t.Fatal("DNS tag was not adapted")
		}
	}
}

func TestBuiltinShadowsocksPlugins(t *testing.T) {
	for _, plugin := range []string{"obfs-local;obfs=tls;obfs-host=cdn.example.test", "v2ray-plugin;tls;host=cdn.example.test;path=/proxy;mux=0"} {
		_, obj := outbound(t, "ss://chacha20-ietf-poly1305:fixture-password@example.test:443?plugin="+url.QueryEscape(plugin))
		name, options, _ := strings.Cut(plugin, ";")
		if obj["plugin"] != name || obj["plugin_opts"] != options {
			t.Fatal("SIP003 options were changed")
		}
	}
	if _, err := Parse([]byte("ss://chacha20-ietf-poly1305:fixture-password@example.test:443?plugin=" + url.QueryEscape("v2ray-plugin;cert=/private.pem"))); err == nil {
		t.Fatal("plugin was allowed to load a local certificate file")
	}
}

func TestAnyTLSURIConversion(t *testing.T) {
	_, obj := outbound(t, "anytls://fixture-password@example.test:443?sni=tls.example.test&fp=chrome&alpn=h2%2Chttp%2F1.1&idle-session-check-interval=30s&idle-session-timeout=1m&min-idle-session=2#fixture")
	if obj["type"] != "anytls" || obj["password"] != "fixture-password" || obj["idle_session_check_interval"] != "30s" || obj["idle_session_timeout"] != "1m" || obj["min_idle_session"] != float64(2) {
		t.Fatal("AnyTLS URI fields lost")
	}
	if _, err := Parse([]byte("anytls://fixture-password@example.test:443?min_idle_session=not-an-integer")); err == nil {
		t.Fatal("accepted a nonnumeric URI session count")
	}
}

func TestConfigDocumentsAreNotParsedAsURILists(t *testing.T) {
	for _, input := range []string{
		"proxies: []",
		"proxies:\n  uri: |\n    trojan://fixture-password@example.test:443#fixture\n",
		"proxies:\n  - trojan://fixture-password@example.test:443#fixture\n",
	} {
		result, err := Parse([]byte(input))
		if err == nil || len(result.Nodes) != 0 {
			t.Fatal("configuration document was accepted as a URI list")
		}
	}
}

func TestJSONPreservesKernelOptions(t *testing.T) {
	input := `{"type":"vmess","server":"example.test","server_port":"443","uuid":"custom-user","global_padding":true,"transport":{"type":"http","path":"/h2"},"domain_resolver":{"server":"source-dns","strategy":"prefer_ipv4","future_option":true},"future_outbound_option":"opaque"}`
	result, err := Parse([]byte(input))
	if err != nil || len(result.Nodes) != 1 {
		t.Fatalf("parse JSON options: %v", err)
	}
	var obj map[string]any
	if err := json.Unmarshal(result.Nodes[0].Outbound, &obj); err != nil {
		t.Fatal(err)
	}
	if obj["server_port"] != float64(443) || obj["security"] != "auto" {
		t.Fatal("existing node normalization changed")
	}
	if obj["uuid"] != "custom-user" || obj["global_padding"] != true || obj["future_outbound_option"] != "opaque" || obj["transport"].(map[string]any)["type"] != "http" {
		t.Fatal("kernel options were filtered by the subscription parser")
	}
	resolver := obj["domain_resolver"].(map[string]any)
	if resolver["server"] != "bootstrap" || resolver["future_option"] != true || len(result.Warnings) != 1 {
		t.Fatal("DNS policy or adaptation diagnostic was lost")
	}
}

func TestKernelOwnsProtocolValidation(t *testing.T) {
	for _, tc := range []struct {
		name, raw string
		wantError bool
	}{
		{"AnyTLS session defaults", `{"type":"anytls","server":"127.0.0.1","server_port":443,"password":"fixture-password","tls":{"enabled":true},"idle_session_check_interval":"-1s","idle_session_timeout":"-1s","min_idle_session":-1}`, false},
		{"unknown plugin", `{"type":"shadowsocks","server":"127.0.0.1","server_port":443,"method":"aes-128-gcm","password":"fixture-password","plugin":"unknown-plugin"}`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			result, err := Parse([]byte(tc.raw))
			if err != nil {
				t.Fatalf("parser duplicated kernel validation: %v", err)
			}
			client, err := singbox.NewWithOptions(context.Background(), []engine.Node{{ID: "node", Outbound: result.Nodes[0].Outbound}}, singbox.Options{})
			if client != nil {
				_ = client.Close()
			}
			if (err != nil) != tc.wantError {
				t.Fatalf("kernel error=%v, want error=%t", err, tc.wantError)
			}
		})
	}
}

func TestIgnoredURIParameterAggregation(t *testing.T) {
	document := "vless://0e48d5ea-4693-4a24-a111-3ea1b9c5e9d4@example.com:443?zzz-future-param=1&sni=example.com#n1\n" +
		"vless://0e48d5ea-4693-4a24-a111-3ea1b9c5e9d4@example.com:443?zzz-future-param=2&sni=example.com#n2"
	result, err := Parse([]byte(document))
	if err != nil || len(result.Nodes) != 2 {
		t.Fatalf("nodes=%d err=%v warnings=%v", len(result.Nodes), err, result.Warnings)
	}
	if len(result.Warnings) != 1 || !strings.Contains(result.Warnings[0], "zzz-future-param") || !strings.Contains(result.Warnings[0], "2 entries") {
		t.Fatalf("expected one aggregated warning, got %v", result.Warnings)
	}
}

func TestVLESSURIUpgrades(t *testing.T) {
	base := "vless://" + testUUID + "@vless.example.test:443"
	_, obj := outbound(t, base+"?pbk=fixture-public-key&sid=abcd&spx=%2F&sni=vless.example.test&fp=chrome#Reality")
	tls := obj["tls"].(map[string]any)
	reality := tls["reality"].(map[string]any)
	if reality["public_key"] != "fixture-public-key" || reality["short_id"] != "abcd" || tls["utls"].(map[string]any)["fingerprint"] != "chrome" {
		t.Fatalf("silent Reality parameters were lost: %v", tls)
	}
	if result, err := Parse([]byte(base + "?security=reality&sni=vless.example.test")); err == nil || len(result.Nodes) != 0 {
		t.Fatalf("accepted Reality without a public key: %v", result.Warnings)
	}
	// A Reality public key also upgrades protocols whose silent default is TLS.
	_, trojanReality := outbound(t, "trojan://trojan-secret@trojan.example.test:443?pbk=fixture-public-key&sid=abcd#TR")
	if trojanReality["tls"].(map[string]any)["reality"].(map[string]any)["public_key"] != "fixture-public-key" {
		t.Fatalf("silent Reality promotion was lost for trojan: %v", trojanReality)
	}
	_, ws := outbound(t, base+"?security=tls&type=ws&path=%2Fws%3Fed%3D2048&host=cdn.example.test")
	transport := ws["transport"].(map[string]any)
	if transport["path"] != "/ws" || transport["max_early_data"] != float64(2048) || transport["early_data_header_name"] != "Sec-WebSocket-Protocol" {
		t.Fatalf("path early data was lost: %v", transport)
	}
	_, query := outbound(t, base+"?security=tls&type=ws&path=%2Fws&ed=1024&eh=X-Fixture-Header")
	transport = query["transport"].(map[string]any)
	if transport["max_early_data"] != float64(1024) || transport["early_data_header_name"] != "X-Fixture-Header" {
		t.Fatalf("query early data was lost: %v", transport)
	}
	_, merged := outbound(t, base+"?security=tls&type=ws&path=%2Fws%3Fed%3D2048&ed=1024&eh=X-Fixture-Header")
	transport = merged["transport"].(map[string]any)
	if transport["max_early_data"] != float64(2048) || transport["early_data_header_name"] != "X-Fixture-Header" {
		t.Fatalf("early data precedence or header merge was lost: %v", transport)
	}
	_, alpn := outbound(t, base+"?security=tls&alpn=h2%2C+http%2F1.1")
	if want := []any{"h2", "http/1.1"}; !reflect.DeepEqual(alpn["tls"].(map[string]any)["alpn"], want) {
		t.Fatalf("ALPN was not trimmed: %v", alpn["tls"])
	}
	_, caps := outbound(t, base+"?SNI=Cap.example.test&Type=ws&path=%2Fws&ALPN=h2&packet-encoding=xudp")
	capsTransport := caps["transport"].(map[string]any)
	// Uppercase keys are consumed even where they have no effect (plain VLESS
	// keeps TLS off), so they must not surface as document warnings.
	if caps["tls"] != nil || caps["packet_encoding"] != "xudp" || capsTransport["type"] != "ws" {
		t.Fatalf("case-insensitive or aliased parameters were lost: %v", caps)
	}
	_, insecure := outbound(t, base+"?security=tls&allow-insecure=yes")
	if insecure["tls"].(map[string]any)["insecure"] != true {
		t.Fatalf("yes spelling of the insecure flag was lost: %v", insecure)
	}
	_, grpc := outbound(t, base+"?security=tls&type=grpc&path=FixtureService")
	if grpc["transport"].(map[string]any)["service_name"] != "FixtureService" {
		t.Fatalf("gRPC path fallback was lost: %v", grpc["transport"])
	}
	_, upgrade := outbound(t, base+"?security=tls&type=httpupgrade&path=%2Fupgrade&host=cdn.example.test")
	transport = upgrade["transport"].(map[string]any)
	if transport["type"] != "httpupgrade" || transport["path"] != "/upgrade" || transport["host"] != "cdn.example.test" {
		t.Fatalf("HTTP upgrade transport was lost: %v", transport)
	}
	_, h2 := outbound(t, base+"?security=tls&type=h2&host=a.example.test%2C+b.example.test&path=%2Fh2")
	transport = h2["transport"].(map[string]any)
	if transport["type"] != "http" || !reflect.DeepEqual(transport["host"], []any{"a.example.test", "b.example.test"}) || transport["path"] != "/h2" {
		t.Fatalf("h2 transport was lost: %v", transport)
	}
	_, fake := outbound(t, base+"?security=tls&headerType=http&host=fake.example.test")
	transport = fake["transport"].(map[string]any)
	if transport["type"] != "http" || transport["path"] != "/" || !reflect.DeepEqual(transport["host"], []any{"fake.example.test"}) {
		t.Fatalf("TCP http header transport was lost: %v", transport)
	}
	expectRejected := func(link, fragment string) {
		t.Helper()
		result, err := Parse([]byte(link))
		if err == nil || len(result.Nodes) != 0 {
			t.Fatalf("accepted unsupported node %q", link)
		}
		if !strings.Contains(strings.Join(result.Warnings, " "), fragment) {
			t.Fatalf("diagnostic does not name %q: %v", fragment, result.Warnings)
		}
	}
	expectRejected(base+"?security=tls&type=grpc&mode=echostream", "echostream")
	expectRejected(base+"?security=xtls", "xtls")
	expectRejected(base+"?security=tls&type=quic", "quic")
}

func TestVMessAEADURLForm(t *testing.T) {
	_, obj := outbound(t, "vmess://"+testUUID+"@vmess.example.test:8443?encryption=auto&security=tls&sni=vmess.example.test&type=ws&path=%2Fws&host=cdn.example.test&packet-encoding=xudp#VM")
	if obj["type"] != "vmess" || obj["uuid"] != testUUID || obj["security"] != "auto" || obj["packet_encoding"] != "xudp" {
		t.Fatalf("VMess URL form fields were lost: %v", obj)
	}
	if obj["tls"].(map[string]any)["server_name"] != "vmess.example.test" || obj["transport"].(map[string]any)["type"] != "ws" {
		t.Fatalf("VMess URL form TLS or transport was lost: %v", obj)
	}
	result, err := Parse([]byte("vmess://" + testUUID + "@vmess.example.test:8443?encryption=aes-128-gcm"))
	if err == nil || len(result.Nodes) != 0 || !strings.Contains(strings.Join(result.Warnings, " "), "aes-128-gcm") {
		t.Fatalf("wire encryption accepted or unnamed: err=%v warnings=%v", err, result.Warnings)
	}
}

func TestVMessJSONUpgrades(t *testing.T) {
	payload := func(fields string) string {
		document := `{"v":"2","ps":"VM","add":"vmess.example.test","port":"443","id":"` + testUUID + `","aid":"0"` + fields + "}"
		return "vmess://" + base64.StdEncoding.EncodeToString([]byte(document))
	}
	_, obj := outbound(t, payload(`,"net":"h2","type":"none","host":"a.example.test, b.example.test","path":"/h2","tls":"true","sni":"vmess.example.test"`))
	if obj["tls"].(map[string]any)["enabled"] != true {
		t.Fatalf("VMess tls=true flag was lost: %v", obj)
	}
	transport := obj["transport"].(map[string]any)
	if transport["type"] != "http" || !reflect.DeepEqual(transport["host"], []any{"a.example.test", "b.example.test"}) || transport["path"] != "/h2" {
		t.Fatalf("VMess h2 transport was lost: %v", transport)
	}
	_, fake := outbound(t, payload(`,"net":"tcp","type":"http","host":"fake.example.test"`))
	transport = fake["transport"].(map[string]any)
	if transport["type"] != "http" || transport["path"] != "/" {
		t.Fatalf("VMess http header transport was lost: %v", transport)
	}
	_, upgrade := outbound(t, payload(`,"net":"httpupgrade","type":"none","host":"cdn.example.test"`))
	transport = upgrade["transport"].(map[string]any)
	if transport["type"] != "httpupgrade" || transport["host"] != "cdn.example.test" {
		t.Fatalf("VMess httpupgrade transport was lost: %v", transport)
	}
}

func TestHysteria2URIConversion(t *testing.T) {
	_, obj := outbound(t, "hy2://hy-secret@hy2.example.test:8443?obfs=SALAMANDER&obfsPassword=obfs-secret&mport=20000-40000%2C50000&hop-interval=30&up=50%20Mbps&down=200&sni=hy2.example.test#HY2")
	if obj["password"] != "hy-secret" {
		t.Fatalf("Hysteria2 password lost: %v", obj)
	}
	obfs := obj["obfs"].(map[string]any)
	if obfs["type"] != "salamander" || obfs["password"] != "obfs-secret" {
		t.Fatalf("obfuscation was not canonicalized: %v", obfs)
	}
	if want := []any{"20000:40000", "50000:50000"}; !reflect.DeepEqual(obj["server_ports"], want) {
		t.Fatalf("port hopping ranges lost: %v", obj["server_ports"])
	}
	if obj["hop_interval"] != "30s" || obj["up_mbps"] != float64(50) || obj["down_mbps"] != float64(200) {
		t.Fatalf("hop interval or bandwidth lost: %v", obj)
	}
	_, secretOnly := outbound(t, "hy2://:secret@hy2.example.test:8443?obfs=none")
	if secretOnly["password"] != "secret" || secretOnly["obfs"] != nil {
		t.Fatalf("password-component auth or obfs=none handling failed: %v", secretOnly)
	}
}

func TestTUICURIConversion(t *testing.T) {
	link := "tuic://0e48d5ea-4693-4a24-a111-3ea1b9c5e9d4:tuic-secret@tuic.example.test:8443" +
		"?congestion_control=bbr&udp_relay_mode=native&reduce-rtt=true&alpn=h3&sni=tuic.example.test&allow-insecure=1&disable-sni=1#TUIC"
	_, obj := outbound(t, link)
	if obj["uuid"] != "0e48d5ea-4693-4a24-a111-3ea1b9c5e9d4" || obj["password"] != "tuic-secret" {
		t.Fatalf("TUIC credentials lost: %v", obj)
	}
	if obj["congestion_control"] != "bbr" || obj["udp_relay_mode"] != "native" || obj["zero_rtt_handshake"] != true {
		t.Fatalf("TUIC options lost: %v", obj)
	}
	tls := obj["tls"].(map[string]any)
	if tls["enabled"] != true || tls["server_name"] != "tuic.example.test" || tls["insecure"] != true || tls["disable_sni"] != true || !reflect.DeepEqual(tls["alpn"], []any{"h3"}) {
		t.Fatalf("TUIC TLS lost: %v", tls)
	}
	_, stream := outbound(t, "tuic://0e48d5ea-4693-4a24-a111-3ea1b9c5e9d4:tuic-secret@tuic.example.test:8443?udp-over-stream=1&congestion-control=new_reno")
	if stream["udp_over_stream"] != true || stream["congestion_control"] != "new_reno" {
		t.Fatalf("TUIC stream or dashed alias lost: %v", stream)
	}
	result, err := Parse([]byte("tuic://0e48d5ea-4693-4a24-a111-3ea1b9c5e9d4:tuic-secret@tuic.example.test:8443?congestion_control=vegas"))
	if err == nil || len(result.Nodes) != 0 || !strings.Contains(strings.Join(result.Warnings, " "), "vegas") {
		t.Fatalf("bad congestion control accepted or unnamed: err=%v warnings=%v", err, result.Warnings)
	}
}

func TestWireGuardURIConversion(t *testing.T) {
	private, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	peerKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	privateKey, publicKey := base64.StdEncoding.EncodeToString(private.Bytes()), base64.StdEncoding.EncodeToString(peerKey.PublicKey().Bytes())
	link := "wireguard://" + url.QueryEscape(privateKey) + "@wg.example.test:51820" +
		"?public-key=" + url.QueryEscape(publicKey) + "&ip=10.2.0.2%2F32&ipv6=fd00%3A%3A2%2F128" +
		"&allowed-ips=0.0.0.0%2F0%2C%3A%3A%2F0&reserved=1%2C2%2C3&mtu=1420&dns=1.1.1.1#tunnel"
	name, obj := outbound(t, link)
	if name != "tunnel" || obj["private_key"] != privateKey || obj["mtu"] != float64(1420) {
		t.Fatalf("WireGuard URI fields lost: name=%q obj=%v", name, obj)
	}
	if want := []any{"10.2.0.2/32", "fd00::2/128"}; !reflect.DeepEqual(obj["address"], want) {
		t.Fatalf("WireGuard tunnel addresses lost: %v", obj["address"])
	}
	peer := obj["peers"].([]any)[0].(map[string]any)
	if peer["public_key"] != publicKey || peer["address"] != "wg.example.test" || peer["port"] != float64(51820) {
		t.Fatalf("WireGuard peer endpoint lost: %v", peer)
	}
	if want := []any{"0.0.0.0/0", "::/0"}; !reflect.DeepEqual(peer["allowed_ips"], want) || !reflect.DeepEqual(peer["reserved"], []any{float64(1), float64(2), float64(3)}) {
		t.Fatalf("WireGuard peer routes or reserved bytes lost: %v", peer)
	}
	defaultName, defaults := outbound(t, "wireguard://"+url.QueryEscape(privateKey)+"@wg.example.test:51820?public-key="+url.QueryEscape(publicKey))
	if defaultName != "wireguard-wg.example.test:51820" {
		t.Fatalf("default WireGuard node name changed: %q", defaultName)
	}
	defaultPeer := defaults["peers"].([]any)[0].(map[string]any)
	if !reflect.DeepEqual(defaultPeer["allowed_ips"], []any{"0.0.0.0/0", "::/0"}) {
		t.Fatalf("default WireGuard routes lost: %v", defaultPeer)
	}
	result, err := Parse([]byte(link))
	if err != nil {
		t.Fatal(err)
	}
	client, err := singbox.NewWithOptions(context.Background(), []engine.Node{{ID: "wg", Outbound: result.Nodes[0].Outbound}}, singbox.Options{})
	if err != nil {
		// WireGuard requires the gVisor netstack; plain builds skip this test.
		if strings.Contains(err.Error(), "with_gvisor") {
			t.Skip("sing-box build does not include gVisor")
		}
		t.Fatalf("sing-box rejected the WireGuard endpoint: %v", err)
	}
	if err := client.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestMalformedQueryKeepsValidPairs(t *testing.T) {
	// url.ParseQuery only loses the malformed pair; the node must survive.
	_, obj := outbound(t, "vless://"+testUUID+"@vless.example.test:443?security=tls&sni=vless.example.test&broken=%zz")
	if obj["tls"].(map[string]any)["server_name"] != "vless.example.test" {
		t.Fatalf("valid query pairs were dropped with the malformed one: %v", obj)
	}
}

func TestPlainProxyURIForms(t *testing.T) {
	_, socks := outbound(t, "socks5h://socks-user:socks-pass@198.29.105.12:1080#S")
	if socks["type"] != "socks" || socks["version"] != "5" || socks["username"] != "socks-user" || socks["password"] != "socks-pass" {
		t.Fatalf("socks5h scheme was not recognized: %v", socks)
	}
	_, encoded := outbound(t, "http://"+base64.StdEncoding.EncodeToString([]byte("plain-user:plain-pass"))+"@198.29.104.2:8080#H")
	if encoded["username"] != "plain-user" || encoded["password"] != "plain-pass" {
		t.Fatalf("base64 userinfo was not decoded: %v", encoded)
	}
	_, uot := outbound(t, "ss://aes-128-gcm:ss-secret@example.test:443?udp-over-tcp=1#U")
	if uot["udp_over_tcp"] != true {
		t.Fatalf("UDP over TCP flag lost: %v", uot)
	}
	if result, err := Parse([]byte("ssr://aGVsbG8=")); err == nil || len(result.Nodes) != 0 || !strings.Contains(strings.Join(result.Warnings, " "), "ssr") {
		t.Fatalf("ssr scheme accepted or unnamed: err=%v warnings=%v", err, result.Warnings)
	}
}

func TestURIKernelConstruction(t *testing.T) {
	var nodes []engine.Node
	add := func(label, link string) {
		t.Helper()
		result, err := Parse([]byte(link))
		if err != nil || len(result.Nodes) != 1 || len(result.Warnings) != 0 {
			t.Fatalf("%s: parse err=%v nodes=%d warnings=%v", label, err, len(result.Nodes), result.Warnings)
		}
		nodes = append(nodes, engine.Node{ID: label, Outbound: result.Nodes[0].Outbound})
	}
	add("hysteria2-ports", "hy2://hy-secret@hy2.example.test:8443?mport=20000-40000%2C50000&hop-interval=30&obfs=salamander&obfs-password=obfs-secret&sni=hy2.example.test")
	add("vless-http", "vless://"+testUUID+"@vless.example.test:443?security=tls&type=http&host=cdn.example.test&path=%2Fh2")
	add("httpupgrade", "trojan://trojan-secret@trojan.example.test:443?type=httpupgrade&path=%2Fupgrade&host=cdn.example.test")
	client, err := singbox.NewWithOptions(context.Background(), nodes, singbox.Options{})
	if err != nil {
		t.Fatalf("sing-box rejected translated URI nodes: %v", err)
	}
	if err := client.Close(); err != nil {
		t.Fatal(err)
	}
	// TUIC's mapping is verified separately: this engine build does not
	// register the TUIC outbound yet.
	result, err := Parse([]byte("tuic://0e48d5ea-4693-4a24-a111-3ea1b9c5e9d4:tuic-secret@tuic.example.test:8443?congestion_control=bbr&udp_relay_mode=native&reduce-rtt=true&alpn=h3&sni=tuic.example.test"))
	if err != nil {
		t.Fatal(err)
	}
	client, err = singbox.NewWithOptions(context.Background(), []engine.Node{{ID: "tuic", Outbound: result.Nodes[0].Outbound}}, singbox.Options{})
	if err != nil {
		if strings.Contains(err.Error(), "unknown outbound type: tuic") {
			t.Skip("engine build does not register the TUIC outbound yet")
		}
		t.Fatalf("sing-box rejected the TUIC node: %v", err)
	}
	if err := client.Close(); err != nil {
		t.Fatal(err)
	}
}
