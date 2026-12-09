package parser

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

func TestBase64DecodeGuard(t *testing.T) {
	encode := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	tests := []struct {
		name  string
		input string
		ok    bool
	}{
		{"URI list", encode("ss://YWVzLTEyOC1nY206cHc@example.com:443#n1"), true},
		{"Clash with settings first", encode("mixed-port: 7890\nproxies:\n- {name: n1, type: ss, server: example.com, port: 443, cipher: aes-128-gcm, password: p}"), true},
		{"WireGuard profile", encode("[Interface]\nPrivateKey = AAA\nAddress = 172.16.0.2/32\n[Peer]\nPublicKey = BBB\nEndpoint = engage.cloudflareclient.com:2408"), true},
		{"plain text garbage", encode("this is just some random text blob"), false},
		{"hex-like token", encode("deadbeefdeadbeef"), false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			result, err := Parse([]byte(tc.input))
			if tc.ok && (err != nil || len(result.Nodes) == 0) {
				t.Fatalf("expected subscription, got nodes=%d err=%v warnings=%v", len(result.Nodes), err, result.Warnings)
			}
			if !tc.ok && err == nil {
				t.Fatalf("expected rejection of non-subscription payload, got nodes=%d", len(result.Nodes))
			}
		})
	}
}

func TestRequiredNodeFields(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		missing string
	}{
		{"vmess without uuid", `{"type":"vmess","server":"example.com","server_port":443}`, "uuid"},
		{"trojan without password", `{"type":"trojan","server":"example.com","server_port":443}`, "password"},
		{"tuic minimal", `{"type":"tuic","server":"example.com","server_port":443,"uuid":"0e48d5ea-4693-4a24-a111-3ea1b9c5e9d4","password":"pw"}`, ""},
		{"tuic without password", `{"type":"tuic","server":"example.com","server_port":443,"uuid":"0e48d5ea-4693-4a24-a111-3ea1b9c5e9d4"}`, "password"},
		{"hysteria with users", `{"type":"hysteria","server":"example.com","server_port":443,"users":[{"auth_str":"pw"}]}`, ""},
		{"hysteria without auth", `{"type":"hysteria","server":"example.com","server_port":443}`, "auth_str"},
		{"snell without psk", `{"type":"snell","server":"example.com","server_port":443}`, "psk"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			result, err := Parse([]byte(tc.input))
			if tc.missing == "" {
				if err != nil || len(result.Nodes) != 1 {
					t.Fatalf("expected node, got nodes=%d err=%v warnings=%v", len(result.Nodes), err, result.Warnings)
				}
				return
			}
			if err == nil || len(result.Nodes) != 0 {
				t.Fatalf("expected rejection, got nodes=%d err=%v", len(result.Nodes), err)
			}
			if !strings.Contains(strings.Join(result.Warnings, " "), tc.missing) {
				t.Fatalf("warning does not name the missing field %q: %v", tc.missing, result.Warnings)
			}
		})
	}
}

func TestPortRangeList(t *testing.T) {
	list, err := portRangeList("20000-40000, 50000;60000-60001")
	if err != nil || len(list) != 3 || list[0] != "20000:40000" || list[1] != "50000:50000" || list[2] != "60000:60001" {
		t.Fatalf("unexpected ranges: %v, %v", list, err)
	}
	for _, bad := range []string{"abc-x", "60000-4000", ""} {
		if _, err := portRangeList(bad); err == nil {
			t.Fatalf("expected error for %q", bad)
		}
	}
}

func TestMixedDocumentImport(t *testing.T) {
	// Share links and provider proxy lines in one paste: every recognizable
	// entry imports, the junk line becomes a warning.
	doc := "vless://0e48d5ea-4693-4a24-a111-3ea1b9c5e9d4@example.com:443?sni=example.com#vl\n" +
		"socks5://u:p@10.0.0.8:1080#sk\n" +
		"1.2.3.4:8080:user:pass\n" +
		"this-line-is-garbage\n" +
		"# comment"
	result, err := Parse([]byte(doc))
	if err != nil || len(result.Nodes) != 3 {
		t.Fatalf("nodes=%d err=%v warnings=%v", len(result.Nodes), err, result.Warnings)
	}
	types := map[string]bool{}
	for _, node := range result.Nodes {
		var got map[string]any
		if json.Unmarshal(node.Outbound, &got) != nil {
			t.Fatal("bad outbound")
		}
		types[got["type"].(string)] = true
	}
	if !types["vless"] || !types["socks"] || !types["http"] {
		t.Fatalf("mixed types incomplete: %v", types)
	}
	if len(result.Warnings) != 1 || !strings.Contains(result.Warnings[0], "entry 4") {
		t.Fatalf("expected one warning for the junk line: %v", result.Warnings)
	}

	// A Clash document whose YAML is broken still salvages the URI lines
	// instead of failing the whole paste.
	broken := "proxies: [\n  this is not: valid: yaml\n]\n" + "ss://YWVzLTEyOC1nY206cHc@example.org:443#salvaged\n"
	result, err = Parse([]byte(broken))
	if err != nil || len(result.Nodes) != 1 {
		t.Fatalf("salvage nodes=%d err=%v warnings=%v", len(result.Nodes), err, result.Warnings)
	}
}
