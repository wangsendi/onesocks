package parser

import (
	"encoding/base64"
	"net/url"
	"strings"
	"testing"
)

// fuzzSeeds collects representative inputs from the package's unit-test
// corpus: share links covering every URI branch, Clash YAML, Surge profiles,
// provider proxy lists, WireGuard profiles, sing-box/V2Ray JSON, base64
// wrapped documents, plain garbage and raw non-UTF-8 bytes.
func fuzzSeeds() []string {
	const (
		uuid      = "11111111-2222-4333-8444-555555555555"
		wgPrivate = "kEQENLkCgEMc8WvEBtpRC07GVbUyKP9beAa8d3FbHlk="
		wgPublic  = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="
	)
	clashNode := `{name: "节点 # 01", type: ss, server: example.com, port: 443, cipher: aes-128-gcm, password: "pass:#word"}`
	vmessPayload := `{"v":"2","ps":"节点","add":"example.com","port":"443","id":"` + uuid + `","aid":"0","net":"ws","type":"none","host":"cdn.example.com","path":"/ws","tls":"tls","sni":"example.com","scy":"auto"}`
	uriList := "ss://aes-128-gcm:secret@[::1]:8388#香港\nsocks5h://u:p@198.29.105.12:1080#S\n"
	clashDoc := "proxies: [" + clashNode + "]"
	surgeDoc := "[Proxy]\n" +
		"香港SS = ss, 127.0.0.1, 8388, encrypt-method=aes-128-gcm, password=fixture-password, udp-relay=true\n" +
		"VMess = vmess, 127.0.0.1, 443, username=" + uuid + "\n" +
		"TUIC = tuic, 127.0.0.1, 443, uuid=" + uuid + ", password=fixture-password, sni=tls.example.test, alpn=h3, congestion-control=bbr\n" +
		"SOCKS5 = socks5, 127.0.0.1, 1080, user=proxy-user, pass=proxy-pass\n"
	wireguardDoc := "[Interface]\n" +
		"PrivateKey = " + wgPrivate + "\n" +
		"Address = 172.16.0.2/32\nAddress = 2606:4700:110:8d44::1/128\nDNS = 1.1.1.1\nMTU = 1280\n" +
		"[Peer]\nPublicKey = " + wgPublic + "\nEndpoint = engage.cloudflareclient.com:2408\nAllowedIPs = 0.0.0.0/0\n"

	var seeds []string
	add := func(seed string) { seeds = append(seeds, seed) }

	// VLESS share links: every transport, Reality, aliases, rejected forms.
	add("vless://" + uuid + "@example.com:443?security=tls&sni=example.com#A")
	add("vless://" + uuid + "@example.com:443?security=reality&sni=example.com&fp=chrome&pbk=public-key&sid=abcd&flow=xtls-rprx-vision&spx=%2F#R")
	add("vless://" + uuid + "@example.com:443?pbk=public-key&sid=abcd#silent-reality")
	add("vless://" + uuid + "@example.com:443?security=tls&type=ws&path=%2Fws%3Fed%3D2048&host=cdn.example.test#WS")
	add("vless://" + uuid + "@example.com:443?security=tls&type=ws&path=%2Fws&ed=1024&eh=X-Fixture-Header#ED")
	add("vless://" + uuid + "@example.com:443?security=tls&type=grpc&path=FixtureService#G")
	add("vless://" + uuid + "@example.com:443?security=tls&type=grpc&mode=gun&serviceName=proxy#GRPC")
	add("vless://" + uuid + "@example.com:443?security=tls&type=h2&host=a.example.test%2C+b.example.test&path=%2Fh2#H2")
	add("vless://" + uuid + "@example.com:443?security=tls&type=httpupgrade&path=%2Fupgrade&host=cdn.example.test#U")
	add("vless://" + uuid + "@example.com:443?security=tls&headerType=http&host=fake.example.test#F")
	add("vless://" + uuid + "@example.com:443?SNI=Cap.example.test&Type=ws&path=%2Fws&ALPN=h2&packet-encoding=xudp&allow-insecure=yes#C")
	add("vless://" + uuid + "@example.com:443?security=tls&alpn=h2%2C+http%2F1.1#ALPN")
	add("vless://" + uuid + "@example.com:443?security=tls&sni=vless.example.test&broken=%zz#BROKEN")
	add("vless://0e48d5ea-4693-4a24-a111-3ea1b9c5e9d4@example.com:443?zzz-future-param=1&sni=example.com#n1")
	add("vless://" + uuid + "@example.com:443?pinSHA256=abc#PIN")
	add("vless://" + uuid + ":password@example.com:443#BADCREDS")
	add("vless://" + uuid + "@example.com:443?security=xtls#XTLS")
	add("vless://" + uuid + "@example.com:443?security=tls&type=quic#QUIC")
	add("vless://" + uuid + "@example.com:443?security=reality&sni=example.com#NOPBK")

	// Trojan and AnyTLS.
	add("trojan://password@example.com:443?type=ws&host=cdn.example.com&path=%2Fsocket&allowInsecure=1#WS")
	add("trojan://trojan-secret@trojan.example.test:443?pbk=public-key&sid=abcd#TR")
	add("trojan://trojan-secret@trojan.example.test:443?type=httpupgrade&path=%2Fupgrade&host=cdn.example.test#T")
	add("anytls://fixture-password@example.test:443?sni=tls.example.test&fp=chrome&alpn=h2%2Chttp%2F1.1&idle-session-check-interval=30s&idle-session-timeout=1m&min-idle-session=2#fixture")
	add("anytls://fixture-password@example.test:443?min_idle_session=not-an-integer#A")

	// TUIC.
	add("tuic://0e48d5ea-4693-4a24-a111-3ea1b9c5e9d4:tuic-secret@tuic.example.test:8443?congestion_control=bbr&udp_relay_mode=native&reduce-rtt=true&alpn=h3&sni=tuic.example.test&allow-insecure=1&disable-sni=1#TUIC")
	add("tuic://0e48d5ea-4693-4a24-a111-3ea1b9c5e9d4:tuic-secret@tuic.example.test:8443?udp-over-stream=1&congestion-control=new_reno#T2")
	add("tuic://0e48d5ea-4693-4a24-a111-3ea1b9c5e9d4:tuic-secret@tuic.example.test:8443?congestion_control=vegas#T3")
	add("tuic://0e48d5ea-4693-4a24-a111-3ea1b9c5e9d4@tuic.example.test:8443?security=none#T4")

	// Hysteria2: obfuscation, port hopping, bandwidth, credential spellings.
	add("hy2://hy-secret@hy2.example.test:8443?obfs=SALAMANDER&obfsPassword=obfs-secret&mport=20000-40000%2C50000&hop-interval=30&up=50%20Mbps&down=200&sni=hy2.example.test#HY2")
	add("hy2://:secret@hy2.example.test:8443?obfs=none#HY2B")
	add("hysteria2://pw@example.com:443?obfs=gecko&obfs-password=secret&mport=1-2;3-4#GECKO")
	add("hy2://pw@example.com:443?obfs-password=orphan#ORPHAN")
	add("hy2://pw@example.com:443?up=-5&hop-interval=zero#BADBW")

	// WireGuard URIs.
	add("wireguard://" + url.QueryEscape(wgPrivate) + "@wg.example.test:51820?public-key=" + url.QueryEscape(wgPublic) +
		"&ip=10.2.0.2%2F32&ipv6=fd00%3A%3A2%2F128&allowed-ips=0.0.0.0%2F0%2C%3A%3A%2F0&reserved=1%2C2%2C3&mtu=1420&dns=1.1.1.1#tunnel")
	add("wireguard://" + url.QueryEscape(wgPrivate) + "@wg.example.test:51820?public-key=" + url.QueryEscape(wgPublic))
	add("wireguard://a:b@wg.example.test:51820?public-key=x#W")

	// Plain proxy share links.
	add("socks5h://socks-user:socks-pass@198.29.105.12:1080#S")
	add("http://" + base64.StdEncoding.EncodeToString([]byte("plain-user:plain-pass")) + "@198.29.104.2:8080#H")
	add("https://u:p@example.com:443?remarks=R#HR")
	add("socks://u:p@[2001:db8::1]:1080#S6")
	add("socks5://user@198.29.105.12:70000#BADPORT")

	// Shadowsocks share forms.
	add("ss://" + base64.RawURLEncoding.EncodeToString([]byte("aes-128-gcm:secret:with:colons")) + "@[::1]:8388#%E9%A6%99%E6%B8%AF")
	add("ss://" + base64.StdEncoding.EncodeToString([]byte("aes-128-gcm:secret:with:colons@[::1]:8388")) + "#%E9%A6%99%E6%B8%AF")
	add("ss://aes-128-gcm:secret%3Awith%3Acolons@[::1]:8388#%E9%A6%99%E6%B8%AF")
	add("ss://chacha20-ietf-poly1305:pw@example.test:443?plugin=obfs-local%3Bobfs%3Dtls%3Bobfs-host%3Dcdn.example.test#P")
	add("ss://aes-128-gcm:ss-secret@example.test:443?udp-over-tcp=1&uot=yes#U")
	add("ss://!!!@host:443#BROKEN")
	add("ssr://aGVsbG8=")

	// VMess: classic base64 payload and AEAD URL form.
	add("vmess://" + base64.StdEncoding.EncodeToString([]byte(vmessPayload)))
	add("vmess://" + base64.RawURLEncoding.EncodeToString([]byte(`{"add":"example.com","port":443,"id":"`+uuid+`","net":"grpc","path":"svc","tls":"tls"}`)))
	add("vmess://" + uuid + "@vmess.example.test:8443?encryption=auto&security=tls&sni=vmess.example.test&type=ws&path=%2Fws&host=cdn.example.test&packet-encoding=xudp#VM")
	add("vmess://" + uuid + "@vmess.example.test:8443?encryption=aes-128-gcm#BADCIPHER")
	add("vmess://" + uuid + "@vmess.example.test:notaport#BADPORT")
	add("vmess://AAAA")
	add("vmess://///")

	// Clash YAML documents.
	add("proxies: [" + clashNode + "]")
	add("proxies:\n- " + clashNode + "\n")
	add("{proxies: [" + clashNode + "]}")
	add("\ufeff# fixture\n---\nmixed-port: 7890\nproxy-groups: [{name: select, type: select, proxies: [节点]}]\nrules: [MATCH,select]\ndns: {nameserver: [https://example.com/dns-query]}\nproxies: [" + clashNode + "]")
	add("defaults: &defaults {type: ss, server: example.com, port: 443, cipher: aes-128-gcm, password: 'pass:#word'}\nproxies:\n- <<: *defaults\n  name: '节点 # 01'\n")
	add("proxies:\n- type: vless\n  server: example.com\n  port: 443\n  uuid: " + uuid + "\n  tls: true\n  servername: tls.example.com\n  flow: xtls-rprx-vision\n  reality-opts: {public-key: fixture-key, short-id: '0123'}\n")
	add("proxies:\n- {type: vmess, server: example.com, port: 443, uuid: " + uuid + ", network: ws, ws-opts: {path: '/proxy?token=abc&ed=2048', headers: {Host: cdn.example.com, X-Test: fixture}}}")
	add("proxies:\n- {type: trojan, server: example.com, port: 443, password: secret, network: grpc, grpc-opts: {grpc-service-name: my-service}}")
	add("proxies:\n- {name: n, type: ss, server: example.com, port: 443, cipher: aes-128-gcm, password: p, smux: {enabled: true}}\n")
	add(`{"proxies":[{"name":"节点 # 01","type":"ss","server":"example.com","port":443,"cipher":"aes-128-gcm","password":"pass:#word"}]}`)

	// Surge profiles.
	add(surgeDoc)
	add("[Proxy]\nbroken = ss, 127.0.0.1\n")
	add("[Proxy]\nhysteria2 = 127.0.0.1, 443, password=pw, download-bandwidth=100, salamander-password=obfs\n")

	// Provider proxy lists.
	add("198.29.104.2:8080:user:pass\n198.29.105.12:1080\n[2001:db8::1]:1080:u:p\n")
	add("example.test:443:onlyuser\nnot a proxy list line\n")

	// WireGuard configuration documents.
	add(wireguardDoc)
	add("[Interface]\nPrivateKey = short\n[Peer]\nPublicKey = " + wgPublic + "\nEndpoint = engage\n")

	// sing-box and V2Ray JSON documents.
	add(`{"outbounds":[{"type":"vless","tag":"HK","server":"example.com","server_port":443,"uuid":"` + uuid + `","tls":{"enabled":true}},{"type":"direct","tag":"direct"}]}`)
	add(`{"type":"vmess","server":"example.test","server_port":"443","uuid":"custom-user","global_padding":true,"transport":{"type":"http","path":"/h2"},"domain_resolver":"source-dns"}`)
	add(`{"tag":"节点","protocol":"vmess","settings":{"vnext":[{"address":"127.0.0.1","port":443,"users":[{"id":"` + uuid + `","alterId":0,"security":"aes-128-gcm","level":0,"email":"display-only"}]}]},"streamSettings":{"network":"ws","security":"tls","tlsSettings":{"serverName":"tls.example.com","allowInsecure":true,"alpn":["http/1.1"]},"wsSettings":{"path":"/ws?token=abc&ed=2048","headers":{"Host":"cdn.example.com"}}},"mux":{"enabled":false,"concurrency":8}}`)
	add(`{"tag":"t","protocol":"trojan","settings":{"servers":[{"address":"127.0.0.1","port":443,"password":"pw","level":0}]},"streamSettings":{"network":"tcp","security":"tls","tcpSettings":{"header":{"type":"none"}}}}`)
	add(`{"tag":"t","protocol":"shadowsocks","settings":{"servers":[{"address":"127.0.0.1","port":443,"method":"aes-128-gcm","password":"pw"}]}}`)

	// Base64 wrapped documents.
	add(base64.StdEncoding.EncodeToString([]byte("vless://" + uuid + "@example.com:443?security=tls&sni=example.com#A\r\ntrojan://pw@example.com:443#B\r\n")))
	add(base64.URLEncoding.EncodeToString([]byte(clashDoc)))
	add(base64.RawStdEncoding.EncodeToString([]byte(uriList)))

	// Garbage and multibyte inputs.
	add("")
	add("\n # only comment\n")
	add("<html>upstream error</html>")
	add("{bad-json}")
	add("proxies: []")
	add(`{"outbounds":[]}`)
	add("c29tZSB0ZXh0")
	add("ss://aes-128-gcm:密码@example.test:443#🚀节点")
	add("vmess://\x00\x01\x02")
	add("vless://" + uuid + "@example.com:443?security=tls&type=\xe2\x98\x83#SNOW")
	add("trojan://pw@")
	add("://")
	add(":")

	return seeds
}

// FuzzParse drives the whole document parser: no input may panic, whatever it
// parses to. Every line is additionally fed to parseURI directly, mirroring
// the per-line loop the parser itself runs for mixed documents.
func FuzzParse(f *testing.F) {
	for _, seed := range fuzzSeeds() {
		f.Add([]byte(seed))
	}
	f.Add([]byte{0x00, 0x01, 0xfe, 0xff, '\n', 's', 's', ':', '/', '/'})
	f.Add([]byte("ss://\xf0\x28\x8c\x28@example.test:443#\xf0\x28\x8c\x28"))
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = Parse(data)
		for _, line := range strings.Split(string(data), "\n") {
			_, _, _ = parseURI(strings.TrimSpace(line))
		}
	})
}

// FuzzParseURI targets the share-link translator alone with the same corpus.
func FuzzParseURI(f *testing.F) {
	for _, seed := range fuzzSeeds() {
		f.Add(seed)
	}
	f.Add("ss://\xf0\x28\x8c\x28@example.test:443#\xf0\x28\x8c\x28")
	f.Fuzz(func(t *testing.T, raw string) {
		_, _, _ = parseURI(raw)
	})
}
