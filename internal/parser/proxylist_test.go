package parser

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

func TestProxyListDocuments(t *testing.T) {
	document := "# provider export\r\n" +
		"216.127.16.2:63912:operator:secret\n" +
		"198.29.104.2:52507:operator2:pass:with:colons\n" +
		"\n" +
		"; comment\n" +
		"74.2.142.5:60960\n" +
		"proxy.example.test:8080:operator3\n" +
		"[2001:db8::1]:9000:user6:pass6\n" +
		"socks5://socks-user:socks-pass@198.29.105.12:50622#SOCKS-entry\n" +
		"invalid-line\n" +
		"1.2.3.4:notaport:operator:secret\n"
	result, err := Parse([]byte(document))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if len(result.Nodes) != 6 || len(result.Warnings) != 2 {
		t.Fatalf("nodes=%d warnings=%v", len(result.Nodes), result.Warnings)
	}
	if !strings.Contains(result.Warnings[0], "entry 10") || !strings.Contains(result.Warnings[1], "entry 11") {
		t.Fatalf("unexpected warnings %v", result.Warnings)
	}
	var objs []map[string]any
	for _, node := range result.Nodes {
		var obj map[string]any
		if err := json.Unmarshal(node.Outbound, &obj); err != nil {
			t.Fatal(err)
		}
		objs = append(objs, obj)
	}
	first := objs[0]
	if result.Nodes[0].Name != "http-216.127.16.2:63912" || first["type"] != "http" || first["server"] != "216.127.16.2" ||
		first["server_port"] != float64(63912) || first["username"] != "operator" || first["password"] != "secret" {
		t.Fatalf("unexpected first entry: name=%q obj=%v", result.Nodes[0].Name, first)
	}
	if objs[1]["username"] != "operator2" || objs[1]["password"] != "pass:with:colons" {
		t.Fatalf("colon password lost: %v", objs[1])
	}
	if _, has := objs[2]["username"]; has {
		t.Fatalf("credentials invented for unauthenticated entry: %v", objs[2])
	}
	if _, has := objs[2]["password"]; has {
		t.Fatalf("credentials invented for unauthenticated entry: %v", objs[2])
	}
	if objs[3]["username"] != "operator3" {
		t.Fatalf("user-only entry mishandled: %v", objs[3])
	}
	if _, has := objs[3]["password"]; has {
		t.Fatalf("user-only entry mishandled: %v", objs[3])
	}
	if objs[4]["server"] != "2001:db8::1" || objs[4]["server_port"] != float64(9000) || result.Nodes[4].Name != "http-[2001:db8::1]:9000" {
		t.Fatalf("bracketed IPv6 entry lost: name=%q obj=%v", result.Nodes[4].Name, objs[4])
	}
	if objs[5]["type"] != "socks" || objs[5]["version"] != "5" || result.Nodes[5].Name != "SOCKS-entry" {
		t.Fatalf("mixed socks5 URI entry lost: %v", objs[5])
	}
}

func TestProxyListBase64Wrapping(t *testing.T) {
	document := "1.2.3.4:60960:operator:secret\n5.6.7.8:60961\n"
	for _, encoding := range []*base64.Encoding{base64.StdEncoding, base64.RawURLEncoding} {
		result, err := Parse([]byte(encoding.EncodeToString([]byte(document))))
		if err != nil || len(result.Nodes) != 2 || len(result.Warnings) != 0 {
			t.Fatalf("encoded proxy list: nodes=%d warnings=%v err=%v", len(result.Nodes), result.Warnings, err)
		}
	}
}

func TestProxyShareURIs(t *testing.T) {
	name, obj := outbound(t, "http://operator:pass%3Aword@198.29.104.2:8080#HTTP-entry")
	if name != "HTTP-entry" || obj["type"] != "http" || obj["username"] != "operator" || obj["password"] != "pass:word" {
		t.Fatalf("http URI fields lost: name=%q obj=%v", name, obj)
	}
	_, obj = outbound(t, "http://1.2.3.4")
	if obj["server_port"] != float64(80) {
		t.Fatalf("http default port wrong: %v", obj)
	}
	if _, has := obj["username"]; has {
		t.Fatalf("guest auth invented: %v", obj)
	}
	_, obj = outbound(t, "https://198.29.106.23?sni=proxy.example.test&allowInsecure=1#HTTPS")
	tls, _ := obj["tls"].(map[string]any)
	if obj["type"] != "http" || obj["server_port"] != float64(443) || tls == nil || tls["server_name"] != "proxy.example.test" || tls["insecure"] != true {
		t.Fatalf("https URI TLS lost: %v", obj)
	}
	name, obj = outbound(t, "socks5://198.29.107.26#SOCKS")
	if name != "SOCKS" || obj["type"] != "socks" || obj["version"] != "5" || obj["server_port"] != float64(1080) {
		t.Fatalf("socks5 URI fields lost: name=%q obj=%v", name, obj)
	}
	name, obj = outbound(t, "socks://operator@1.2.3.4:1180")
	if name != "socks-1.2.3.4:1180" || obj["username"] != "operator" {
		t.Fatalf("socks alias URI wrong: name=%q obj=%v", name, obj)
	}
	if _, has := obj["password"]; has {
		t.Fatalf("socks alias URI wrong: %v", obj)
	}
}

func TestProxyListDetectionBoundaries(t *testing.T) {
	for _, input := range []string{
		"port: 7890\n",
		"mixed-port: 7890\nmode: rule\n",
	} {
		if result, err := Parse([]byte(input)); err == nil || len(result.Nodes) != 0 {
			t.Fatalf("configuration key accepted as proxy list: %q -> %v", input, result.Nodes)
		}
	}
	clash := "mixed-port: 7890\nproxies:\n  - {name: a, type: trojan, server: 198.29.104.2, port: 443, password: x}\n"
	result, err := Parse([]byte(clash))
	if err != nil || len(result.Nodes) != 1 {
		t.Fatalf("legacy Clash document misrouted: %v (%v)", err, result.Warnings)
	}
}
