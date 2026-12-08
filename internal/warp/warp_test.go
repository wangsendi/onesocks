package warp

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"onesocks/internal/parser"
)

func TestPoolConfRoundTripsThroughParserAndIdentityRecovery(t *testing.T) {
	identities := []Identity{
		{PrivateKey: "kEQENLkCgEMc8WvEBtpRC07GVbUyKP9beAa8d3FbHlk=", Address4: "172.16.0.2",
			Address6: "2606:4700:110:8d44::1", PeerKey: "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=",
			Reserved: []byte{164, 142, 78}},
		{PrivateKey: "0NOjRE0cYQvASEHfXhu2dPQEvN1HBGocz3o4ZJOVmHk=", Address4: "172.16.0.2",
			PeerKey: "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=", Reserved: []byte{1, 2, 3}},
	}
	parsed, err := parser.Parse([]byte(PoolConf(identities)))
	if err != nil {
		t.Fatalf("Parse: %v (%v)", err, parsed.Warnings)
	}
	if len(parsed.Nodes) != 2 || parsed.Nodes[0].Name != "warp-1" || parsed.Nodes[1].Name != "warp-2" {
		t.Fatalf("nodes=%d names=%q %q", len(parsed.Nodes), parsed.Nodes[0].Name, parsed.Nodes[1].Name)
	}
	recovered, err := IdentitiesFromSpecs(parsed.Nodes)
	if err != nil {
		t.Fatalf("IdentitiesFromSpecs: %v", err)
	}
	for i, identity := range recovered {
		want := identities[i]
		if identity.PrivateKey != want.PrivateKey || identity.PeerKey != want.PeerKey || identity.Address4 != want.Address4 || identity.Address6 != want.Address6 {
			t.Fatalf("identity %d drifted: %+v", i, identity)
		}
		if string(identity.Reserved) != string(want.Reserved) {
			t.Fatalf("identity %d reserved %v want %v", i, identity.Reserved, want.Reserved)
		}
	}
}

func TestIdentitiesFromSpecsRejectsForeignNodes(t *testing.T) {
	parsed, err := parser.Parse([]byte("ss://YWVzLTEyOC1nY206c2VjcmV0@example.test:443#node\n"))
	if err != nil || len(parsed.Nodes) != 1 {
		t.Fatalf("parse fixture: %v", err)
	}
	if _, err := IdentitiesFromSpecs(parsed.Nodes); err == nil {
		t.Fatal("a shadowsocks node was accepted as a WARP identity")
	}
}

func TestRegisterRetriesTransientFailures(t *testing.T) {
	attempts := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts++
		if attempts == 1 {
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"d1","config":{"client_id":"pI5O","interface":{"addresses":{"v4":"172.16.0.2","v6":"2606:4700:110::1"}},"peers":[{"public_key":"bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="}]}}`))
	}))
	t.Cleanup(server.Close)
	identities, warnings := Register(context.Background(), server.Client(), server.URL, 2)
	if len(identities) != 2 || len(warnings) != 1 {
		t.Fatalf("identities=%d warnings=%v", len(identities), warnings)
	}
	if identities[0].Address4 != "172.16.0.2" || string(identities[0].Reserved) != "\xa4\x8eN" {
		t.Fatalf("identity material wrong: %+v", identities[0])
	}
}
