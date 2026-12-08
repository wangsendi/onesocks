package singbox

import (
	"context"
	"testing"

	"onesocks/internal/engine"
)

// The kernel must accept every outbound type the parser can produce. tuic,
// snell and hysteria(v1) joined the registry alongside the protocols the
// engine always shipped; each fixture mirrors what the import parsers emit.
func TestNewProtocolOutboundRegistration(t *testing.T) {
	for name, outbound := range map[string]string{
		"tuic":     `{"type":"tuic","tag":"t1","server":"127.0.0.1","server_port":443,"uuid":"0e48d5ea-4693-4a24-a111-3ea1b9c5e9d4","password":"pw","congestion_control":"bbr","udp_relay_mode":"native","zero_rtt_handshake":true,"tls":{"enabled":true,"server_name":"example.com","alpn":["h3"]}}`,
		"snell":    `{"type":"snell","tag":"s1","server":"127.0.0.1","server_port":443,"psk":"pw","version":4,"obfs_mode":"http","obfs_host":"example.com"}`,
		"hysteria": `{"type":"hysteria","tag":"h1","server":"127.0.0.1","server_port":443,"auth_str":"pw","up_mbps":10,"down_mbps":50,"server_ports":["20000:40000"],"hop_interval":"30s","tls":{"enabled":true,"server_name":"example.com"}}`,
	} {
		t.Run(name, func(t *testing.T) {
			client, err := NewWithOptions(context.Background(), []engine.Node{{ID: "n", Outbound: []byte(outbound)}}, Options{})
			if err != nil {
				t.Fatalf("kernel rejected %s outbound: %v", name, err)
			}
			if err := client.Close(); err != nil {
				t.Fatal(err)
			}
		})
	}
}
