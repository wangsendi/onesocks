package parser

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

func TestWireGuardConfDocuments(t *testing.T) {
	clientID := base64.StdEncoding.EncodeToString([]byte{0, 42, 7, 251})
	document := "# wgcf profile\n" +
		"[Interface]\n" +
		"PrivateKey = kEQENLkCgEMc8WvEBtpRC07GVbUyKP9beAa8d3FbHlk=\n" +
		"Address = 172.16.0.2/32\n" +
		"Address = 2606:4700:110:8d44::1/128\n" +
		"DNS = 1.1.1.1\n" +
		"MTU = 1280\n" +
		"# client_id: " + clientID + "\n" +
		"[Peer]\n" +
		"PublicKey = bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=\n" +
		"AllowedIPs = 0.0.0.0/0\n" +
		"AllowedIPs = ::/0\n" +
		"PersistentKeepalive = 25\n" +
		"Endpoint = engage.cloudflareclient.com:2408\n"
	result, err := Parse([]byte(document))
	if err != nil || len(result.Nodes) != 1 {
		t.Fatalf("Parse: %v (%v)", err, result.Warnings)
	}
	var obj map[string]any
	if err := json.Unmarshal(result.Nodes[0].Outbound, &obj); err != nil {
		t.Fatal(err)
	}
	if obj["type"] != "wireguard" || obj["private_key"] != "kEQENLkCgEMc8WvEBtpRC07GVbUyKP9beAa8d3FbHlk=" || obj["mtu"] != float64(1280) {
		t.Fatalf("interface fields lost: %v", obj)
	}
	address, _ := obj["address"].([]any)
	if len(address) != 2 || address[0] != "172.16.0.2/32" || address[1] != "2606:4700:110:8d44::1/128" {
		t.Fatalf("addresses lost: %v", obj["address"])
	}
	peers, _ := obj["peers"].([]any)
	peer, _ := peers[0].(map[string]any)
	reserved, _ := peer["reserved"].([]any)
	if peer["public_key"] != "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=" || peer["address"] != "engage.cloudflareclient.com" ||
		peer["port"] != float64(2408) || peer["persistent_keepalive_interval"] != float64(25) {
		t.Fatalf("peer fields lost: %v", peer)
	}
	if len(reserved) != 3 || reserved[0] != float64(42) || reserved[1] != float64(7) || reserved[2] != float64(251) {
		t.Fatalf("client_id reserved bytes wrong: %v", peer["reserved"])
	}
	if result.Nodes[0].Name != "warp" {
		t.Fatalf("unexpected node name %q", result.Nodes[0].Name)
	}
}

func TestWireGuardConfReservedExtension(t *testing.T) {
	document := "[Interface]\nPrivateKey = kEQENLkCgEMc8WvEBtpRC07GVbUyKP9beAa8d3FbHlk=\nAddress = 10.0.0.2/32\n" +
		"Reserved = 1, 2,3\n[Peer]\nPublicKey = bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=\nEndpoint = [2001:db8::1]:51820\n"
	result, err := Parse([]byte(document))
	if err != nil {
		t.Fatalf("Parse: %v (%v)", err, result.Warnings)
	}
	var obj map[string]any
	if err := json.Unmarshal(result.Nodes[0].Outbound, &obj); err != nil {
		t.Fatal(err)
	}
	peers, _ := obj["peers"].([]any)
	peer, _ := peers[0].(map[string]any)
	reserved, _ := peer["reserved"].([]any)
	if len(reserved) != 3 || reserved[0] != float64(1) || reserved[1] != float64(2) || reserved[2] != float64(3) {
		t.Fatalf("Reserved extension lost: %v", peer["reserved"])
	}
	if peer["address"] != "2001:db8::1" || peer["port"] != float64(51820) {
		t.Fatalf("bracketed IPv6 endpoint lost: %v", peer)
	}
	allowed, _ := peer["allowed_ips"].([]any)
	if len(allowed) != 2 || allowed[0] != "0.0.0.0/0" {
		t.Fatalf("allowed_ips default missing: %v", peer["allowed_ips"])
	}
}

func TestWireGuardConfWithoutReservedWarns(t *testing.T) {
	document := "[Interface]\nPrivateKey = kEQENLkCgEMc8WvEBtpRC07GVbUyKP9beAa8d3FbHlk=\nAddress = 10.0.0.2/32\n" +
		"[Peer]\nPublicKey = bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=\nEndpoint = engage.cloudflareclient.com:2408\n"
	result, err := Parse([]byte(document))
	if err != nil || len(result.Nodes) != 1 {
		t.Fatalf("Parse: %v (%v)", err, result.Warnings)
	}
	found := false
	for _, warning := range result.Warnings {
		found = found || strings.Contains(warning, "reserved")
	}
	if !found {
		t.Fatalf("missing reserved warning: %v", result.Warnings)
	}
}

func TestWireGuardConfRejectsIncompleteProfiles(t *testing.T) {
	for name, document := range map[string]string{
		"no peer":       "[Interface]\nPrivateKey = kEQENLkCgEMc8WvEBtpRC07GVbUyKP9beAa8d3FbHlk=\nAddress = 10.0.0.2/32\n",
		"no address":    "[Interface]\nPrivateKey = kEQENLkCgEMc8WvEBtpRC07GVbUyKP9beAa8d3FbHlk=\n[Peer]\nPublicKey = bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=\nEndpoint = engage.cloudflareclient.com:2408\n",
		"no private":    "[Interface]\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=\nEndpoint = engage.cloudflareclient.com:2408\n",
		"no endpoint":   "[Interface]\nPrivateKey = kEQENLkCgEMc8WvEBtpRC07GVbUyKP9beAa8d3FbHlk=\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=\n",
		"bad endpoint":  "[Interface]\nPrivateKey = kEQENLkCgEMc8WvEBtpRC07GVbUyKP9beAa8d3FbHlk=\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=\nEndpoint = engage\n",
	} {
		t.Run(name, func(t *testing.T) {
			if result, err := Parse([]byte(document)); err == nil || len(result.Nodes) != 0 {
				t.Fatalf("incomplete profile accepted: nodes=%d err=%v", len(result.Nodes), err)
			}
		})
	}
}

func TestWireGuardConfMultipleSections(t *testing.T) {
	profile := func(priv, clientID string) string {
		return "[Interface]\nPrivateKey = " + priv + "\nAddress = 172.16.0.2/32\nMTU = 1280\n" +
			"# client_id: " + clientID + "\n[Peer]\nPublicKey = bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=\n" +
			"AllowedIPs = 0.0.0.0/0\nAllowedIPs = ::/0\nEndpoint = engage.cloudflareclient.com:2408\n"
	}
	document := "# two WARP identities\n" +
		profile("kEQENLkCgEMc8WvEBtpRC07GVbUyKP9beAa8d3FbHlk=", "AAAAAQ==") +
		"\n" +
		profile("0NOjRE0cYQvASEHfXhu2dPQEvN1HBGocz3o4ZJOVmHk=", "AAAAAg==") +
		"\n[Interface]\nPrivateKey = short\n" + // incomplete: warned, skipped
		"[Peer]\nPublicKey = bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=\nEndpoint = engage.cloudflareclient.com:2408\n"
	result, err := Parse([]byte(document))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if len(result.Nodes) != 2 || len(result.Warnings) != 1 {
		t.Fatalf("nodes=%d warnings=%v", len(result.Nodes), result.Warnings)
	}
	if result.Nodes[0].Name != "warp-1" || result.Nodes[1].Name != "warp-2" {
		t.Fatalf("section names wrong: %q %q", result.Nodes[0].Name, result.Nodes[1].Name)
	}
	var first map[string]any
	if err := json.Unmarshal(result.Nodes[0].Outbound, &first); err != nil {
		t.Fatal(err)
	}
	if first["private_key"] != "kEQENLkCgEMc8WvEBtpRC07GVbUyKP9beAa8d3FbHlk=" {
		t.Fatalf("first profile keys mixed: %v", first["private_key"])
	}
	peers, _ := first["peers"].([]any)
	peer, _ := peers[0].(map[string]any)
	if got, _ := peer["reserved"].([]any); len(got) != 3 || got[2] != float64(1) {
		t.Fatalf("per-section client_id lost: %v", peer["reserved"])
	}
}

func TestWireGuardLegacyJSONConversion(t *testing.T) {
	name, obj := outbound(t, `{"type":"wireguard","tag":"WARP","server":"engage.cloudflareclient.com","server_port":2408,
		"local_address":["172.16.0.2/32","2606:4700:110::/128"],"private_key":"kEQENLkCgEMc8WvEBtpRC07GVbUyKP9beAa8d3FbHlk=",
		"peer_public_key":"bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=","reserved":[42,7,251],"mtu":1280}`)
	if name != "WARP" || obj["type"] != "wireguard" {
		t.Fatalf("unexpected result: name=%q obj=%v", name, obj)
	}
	for _, legacy := range []string{"server", "server_port", "peer_public_key", "local_address"} {
		if _, has := obj[legacy]; has {
			t.Fatalf("legacy key %s kept", legacy)
		}
	}
	address, _ := obj["address"].([]any)
	if len(address) != 2 || address[0] != "172.16.0.2/32" {
		t.Fatalf("local_address not moved: %v", obj["address"])
	}
	peers, _ := obj["peers"].([]any)
	peer, _ := peers[0].(map[string]any)
	reserved, _ := peer["reserved"].([]any)
	allowed, _ := peer["allowed_ips"].([]any)
	if peer["address"] != "engage.cloudflareclient.com" || peer["port"] != float64(2408) || len(reserved) != 3 || reserved[0] != float64(42) || len(allowed) != 2 {
		t.Fatalf("legacy peer conversion wrong: %v", peer)
	}
}

func TestWireGuardEndpointJSONPassesThrough(t *testing.T) {
	document := `{"endpoints":[{"type":"wireguard","tag":"WARP","address":["172.16.0.2/32"],
		"private_key":"kEQENLkCgEMc8WvEBtpRC07GVbUyKP9beAa8d3FbHlk=",
		"peers":[{"address":"engage.cloudflareclient.com","port":2408,"public_key":"bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=","reserved":[42,7,251]}]}]}`
	// The subscription JSON path only accepts outbounds; an endpoints-only
	// document must not import silently.
	if result, err := Parse([]byte(document)); err == nil && len(result.Nodes) != 0 {
		t.Fatalf("endpoints-only document accepted: %v", result.Nodes)
	}
	outboundDocument := strings.Replace(document, `"endpoints"`, `"outbounds"`, 1)
	result, err := Parse([]byte(outboundDocument))
	if err != nil || len(result.Nodes) != 1 {
		t.Fatalf("endpoint-schema outbound rejected: %v (%v)", err, result.Warnings)
	}
}
