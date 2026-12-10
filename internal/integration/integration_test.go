package integration_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"onesocks/internal/api"
	"onesocks/internal/config"
	"onesocks/internal/domain"
	"onesocks/internal/engine"
	"onesocks/internal/engine/singbox"
	"onesocks/internal/service"
	"onesocks/internal/socks"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/option"
	boxjson "github.com/sagernet/sing/common/json"
	"golang.org/x/net/proxy"
)

func startShadowsocks(t *testing.T) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	_ = listener.Close()
	ctx := singbox.Context(context.Background())
	raw := fmt.Sprintf(`{"log":{"disabled":true},"inbounds":[{"type":"shadowsocks","tag":"test-in","listen":"127.0.0.1","listen_port":%d,"method":"aes-128-gcm","password":"integration-secret"}],"outbounds":[{"type":"direct","tag":"direct"}],"route":{"final":"direct","default_domain_resolver":"local"},"dns":{"servers":[{"type":"local","tag":"local"}]}}`, port)
	var opts option.Options
	if err := boxjson.UnmarshalContext(ctx, []byte(raw), &opts); err != nil {
		t.Fatal(err)
	}
	server, err := box.New(box.Options{Context: ctx, Options: opts})
	if err != nil {
		t.Fatal(err)
	}
	if err = server.Start(); err != nil {
		_ = server.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = server.Close() })
	// Exercise bootstrap DNS for the proxy server itself as well as target DNS.
	return fmt.Sprintf("localhost:%d", port)
}

func TestAPIToSOCKSToSingBoxAndRefresh(t *testing.T) {
	for _, format := range []string{"URI", "Clash", "Surge", "V2RayJSON", "V2RayBase64URI"} {
		t.Run(format, func(t *testing.T) { testAPIToSOCKSToSingBoxAndRefresh(t, format) })
	}
}

func testAPIToSOCKSToSingBoxAndRefresh(t *testing.T, format string) {
	remote := startShadowsocks(t)
	credential := base64.RawStdEncoding.EncodeToString([]byte("aes-128-gcm:integration-secret"))
	var body atomic.Value
	fixture := func(name string) string {
		host, port, _ := net.SplitHostPort(remote)
		uri := "ss://" + credential + "@" + remote + "#" + name
		switch format {
		case "URI":
			return uri
		case "Clash":
			return fmt.Sprintf("proxies:\n- {name: %q, type: ss, server: %q, port: %s, cipher: aes-128-gcm, password: integration-secret, udp: true}\n", name, host, port)
		case "Surge":
			return fmt.Sprintf("[General]\nloglevel = notify\n\n[Proxy]\n%s = ss, %s, %s, encrypt-method=aes-128-gcm, password=integration-secret\n\n[Proxy Group]\n代理选择 = select, %s\n\n[Rule]\nFINAL,代理选择\n", name, host, port, name)
		case "V2RayJSON":
			return fmt.Sprintf(`{"outbounds":[{"tag":%q,"protocol":"shadowsocks","settings":{"servers":[{"address":%q,"port":%s,"method":"aes-128-gcm","password":"integration-secret"}]}}]}`, name, host, port)
		case "V2RayBase64URI":
			return base64.StdEncoding.EncodeToString([]byte(uri + "\n"))
		default:
			t.Fatalf("unsupported subscription fixture format %q", format)
			return ""
		}
	}
	body.Store(fixture("香港01"))
	source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, body.Load().(string)) }))
	defer source.Close()
	opts := service.Options{DataDir: t.TempDir(), FetchTimeout: 3 * time.Second, RefreshInterval: time.Hour, DrainTimeout: time.Second, Factory: func(ctx context.Context, nodes []engine.Node) (engine.Engine, error) {
		return singbox.NewWithOptions(ctx, nodes, singbox.Options{})
	}, Version: "test"}
	manager, err := service.New(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	defer manager.Close()
	control := httptest.NewServer(api.New(manager, config.Config{APIToken: "admin-secret"}))
	defer control.Close()
	request := func(method, path string, payload any, want int) []byte {
		t.Helper()
		var buf bytes.Buffer
		if payload != nil {
			if err := json.NewEncoder(&buf).Encode(payload); err != nil {
				t.Fatal(err)
			}
		}
		req, err := http.NewRequest(method, control.URL+path, &buf)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer admin-secret")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		data, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode != want {
			t.Fatalf("%s %s: status %d, want %d: %s", method, path, resp.StatusCode, want, data)
		}
		return data
	}
	var first domain.MutationResult
	if err := json.Unmarshal(request("POST", "/api/subscriptions", domain.SubscriptionInput{Name: "机场A", URL: source.URL + "/first?token=subscription-token#GLaDOS"}, 201), &first); err != nil {
		t.Fatal(err)
	}
	if first.Subscription.URL != source.URL+"/first?token=subscription-token" {
		t.Fatalf("subscription URL was masked: %q", first.Subscription.URL)
	}
	request("POST", "/api/subscriptions", domain.SubscriptionInput{URL: source.URL + "/second"}, 201)
	var list domain.NodeList
	if err := json.Unmarshal(request("GET", "/api/nodes", nil, 200), &list); err != nil {
		t.Fatal(err)
	}
	if len(list.Items) != 2 {
		t.Fatalf("want 2 nodes, got %+v", list)
	}
	var node domain.NodeInfo
	for _, n := range list.Items {
		if n.SubscriptionID == first.Subscription.ID {
			node = n
		}
	}
	if node.ID == "" || node.Name != "机场A-香港01" {
		t.Fatalf("unexpected node: %+v", node)
	}
	if !bytes.Contains(node.Outbound, []byte("integration-secret")) {
		t.Fatal("node outbound credentials were omitted")
	}
	if !bytes.Contains(request("GET", "/api/subscriptions", nil, 200), []byte("subscription-token")) {
		t.Fatal("subscription list omitted the URL token")
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	socksCtx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- socks.New(manager, socks.Config{}).Serve(socksCtx, listener) }()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()
	dial := func(username, target string) (net.Conn, error) {
		d, err := proxy.SOCKS5("tcp", listener.Addr().String(), &proxy.Auth{User: username, Password: "anything"}, &net.Dialer{Timeout: 3 * time.Second})
		if err != nil {
			return nil, err
		}
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		return d.(proxy.ContextDialer).DialContext(ctx, "tcp", target)
	}
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "through-sing-box") }))
	defer target.Close()
	transport := &http.Transport{DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
		return dial(node.Username, address)
	}}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 10 * time.Second}
	resp, err := client.Get(target.URL)
	if err != nil {
		t.Fatal(err)
	}
	data, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil || string(data) != "through-sing-box" {
		t.Fatalf("proxy response %q: %v", data, err)
	}
	// Keep a real TCP session alive across two generation changes.
	echo, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	go func() {
		conn, err := echo.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = io.Copy(conn, conn)
	}()
	conn, err := dial(node.Name, echo.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	checkEcho := func(text string) {
		t.Helper()
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
		if _, err := io.WriteString(conn, text); err != nil {
			t.Fatal(err)
		}
		got := make([]byte, len(text))
		if _, err := io.ReadFull(conn, got); err != nil {
			t.Fatal(err)
		}
		if string(got) != text {
			t.Fatalf("echo %q", got)
		}
	}
	checkEcho("before")
	if format == "Clash" {
		body.Store("proxies: [{name: unsupported, type: ssr}]\n")
		request("POST", "/api/subscriptions/"+first.Subscription.ID+"/refresh", nil, 422)
		if got := manager.Nodes(first.Subscription.ID); len(got.Items) != 1 || got.Items[0].ID != node.ID {
			t.Fatal("failed Clash refresh discarded the last successful nodes")
		}
		checkEcho("after-failed-clash-refresh")
	}
	// Authentication must pin the old runtime even when CONNECT arrives only
	// after a refresh removes that username from the current node pool.
	pending := authenticateOnly(t, listener.Addr().String(), node.Username)
	body.Store(fixture("香港改名"))
	request("POST", "/api/subscriptions/"+first.Subscription.ID+"/refresh", nil, 200)
	packet := []byte{5, 1, 0, 1, 127, 0, 0, 1, 0, 0}
	binary.BigEndian.PutUint16(packet[8:], uint16(target.Listener.Addr().(*net.TCPAddr).Port))
	packet = append(packet, []byte("GET / HTTP/1.0\r\nHost: localhost\r\n\r\n")...)
	if _, err := pending.Write(packet); err != nil {
		t.Fatal(err)
	}
	var header [4]byte
	if _, err := io.ReadFull(pending, header[:]); err != nil {
		t.Fatal(err)
	}
	if header[0] != 5 || header[1] != 0 || header[2] != 0 || (header[3] != 1 && header[3] != 4) {
		t.Fatalf("authenticated session lost its runtime after refresh: %v", header)
	}
	boundSize := int64(6)
	if header[3] == 4 {
		boundSize = 18
	}
	if _, err := io.CopyN(io.Discard, pending, boundSize); err != nil {
		t.Fatal(err)
	}
	response, err := io.ReadAll(pending)
	_ = pending.Close()
	if err != nil || !bytes.Contains(response, []byte("through-sing-box")) {
		t.Fatalf("authenticated session could not use its pinned runtime: %q, %v", response, err)
	}
	if err := json.Unmarshal(request("GET", "/api/nodes?subscription_id="+url.QueryEscape(first.Subscription.ID), nil, 200), &list); err != nil {
		t.Fatal(err)
	}
	if len(list.Items) != 1 || list.Items[0].ID == node.ID || list.Items[0].ID != domain.NodeID(first.Subscription.ID, "香港改名") || !strings.HasSuffix(list.Items[0].Name, "香港改名") {
		t.Fatalf("node rename did not replace its identity: %+v", list)
	}
	renamed := list.Items[0]
	for _, username := range []string{node.Username, node.Name} {
		if c, err := dial(username, target.Listener.Addr().String()); err == nil {
			_ = c.Close()
			t.Fatalf("renamed node accepted old username %q", username)
		}
	}
	for _, username := range []string{renamed.Username, renamed.Name} {
		c, err := dial(username, target.Listener.Addr().String())
		if err != nil {
			t.Fatalf("renamed node rejected new username %q: %v", username, err)
		}
		_ = c.SetDeadline(time.Now().Add(3 * time.Second))
		if _, err := io.WriteString(c, "GET / HTTP/1.0\r\nHost: localhost\r\n\r\n"); err != nil {
			_ = c.Close()
			t.Fatal(err)
		}
		response, err := io.ReadAll(c)
		_ = c.Close()
		if err != nil || !bytes.Contains(response, []byte("through-sing-box")) {
			t.Fatalf("new username failed to forward through the renamed node: %q, %v", response, err)
		}
	}
	checkEcho("after-refresh")
	request("DELETE", "/api/subscriptions/"+first.Subscription.ID, nil, 204)
	for _, username := range []string{renamed.Username, renamed.Name} {
		if c, err := dial(username, echo.Addr().String()); err == nil {
			_ = c.Close()
			t.Fatal("deleted node accepted a new connection")
		}
	}
	checkEcho("after-delete")
	_ = conn.Close()
	transport.CloseIdleConnections()
	// The remaining subscription and its node IDs survive a process restart.
	remaining := manager.Nodes("")
	if len(remaining.Items) != 1 {
		t.Fatalf("unexpected remaining nodes: %+v", remaining)
	}
	if err := manager.Close(); err != nil {
		t.Fatal(err)
	}
	restored, err := service.New(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	defer restored.Close()
	if got := restored.Nodes(""); len(got.Items) != 1 || got.Items[0].ID != remaining.Items[0].ID {
		t.Fatalf("cache restore failed: %+v", got)
	}
}

// Disabling a node must keep it visible in the API while its username stops
// resolving new SOCKS sessions; re-enabling restores access without a refresh.
func TestAPINodeEnabledGatesSOCKSUsername(t *testing.T) {
	remote := startShadowsocks(t)
	credential := base64.RawStdEncoding.EncodeToString([]byte("aes-128-gcm:integration-secret"))
	source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, "ss://"+credential+"@"+remote+"#香港01\nss://"+credential+"@"+remote+"#日本01")
	}))
	defer source.Close()
	opts := service.Options{DataDir: t.TempDir(), FetchTimeout: 3 * time.Second, RefreshInterval: time.Hour, DrainTimeout: time.Second, Factory: func(ctx context.Context, nodes []engine.Node) (engine.Engine, error) {
		return singbox.NewWithOptions(ctx, nodes, singbox.Options{})
	}, Version: "test"}
	manager, err := service.New(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	defer manager.Close()
	control := httptest.NewServer(api.New(manager, config.Config{}))
	defer control.Close()
	call := func(method, path string, payload any, want int) []byte {
		t.Helper()
		var buf bytes.Buffer
		if payload != nil {
			if err := json.NewEncoder(&buf).Encode(payload); err != nil {
				t.Fatal(err)
			}
		}
		req, err := http.NewRequest(method, control.URL+path, &buf)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		data, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode != want {
			t.Fatalf("%s %s: status %d, want %d: %s", method, path, resp.StatusCode, want, data)
		}
		return data
	}
	call("POST", "/api/subscriptions", domain.SubscriptionInput{Name: "机场A", URL: source.URL}, 201)
	var list domain.NodeList
	if err := json.Unmarshal(call("GET", "/api/nodes", nil, 200), &list); err != nil {
		t.Fatal(err)
	}
	var hongKong, japan domain.NodeInfo
	for _, node := range list.Items {
		switch {
		case strings.HasSuffix(node.Name, "香港01"):
			hongKong = node
		case strings.HasSuffix(node.Name, "日本01"):
			japan = node
		default:
			t.Fatalf("unexpected node: %+v", node)
		}
		if !node.Enabled {
			t.Fatalf("fresh node is disabled: %+v", node)
		}
	}
	if hongKong.ID == "" || japan.ID == "" {
		t.Fatalf("missing fixture nodes: %+v", list)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	socksCtx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- socks.New(manager, socks.Config{}).Serve(socksCtx, listener) }()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "through-sing-box") }))
	defer target.Close()
	dial := func(username string) (string, error) {
		t.Helper()
		d, err := proxy.SOCKS5("tcp", listener.Addr().String(), &proxy.Auth{User: username, Password: "anything"}, &net.Dialer{Timeout: 3 * time.Second})
		if err != nil {
			return "", err
		}
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		conn, err := d.(proxy.ContextDialer).DialContext(ctx, "tcp", target.Listener.Addr().String())
		if err != nil {
			return "", err
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
		if _, err := io.WriteString(conn, "GET / HTTP/1.0\r\nHost: localhost\r\n\r\n"); err != nil {
			return "", err
		}
		response, err := io.ReadAll(conn)
		if err != nil {
			return "", err
		}
		return string(response), nil
	}
	for _, username := range []string{hongKong.Username, japan.Username} {
		if response, err := dial(username); err != nil || !bytes.Contains([]byte(response), []byte("through-sing-box")) {
			t.Fatalf("username %q before disable: %q, %v", username, response, err)
		}
	}
	var updated struct {
		Updated int `json:"updated"`
	}
	if err := json.Unmarshal(call("POST", "/api/nodes/enabled", map[string]any{"ids": []string{hongKong.ID, "n_missing"}, "enabled": false}, 200), &updated); err != nil {
		t.Fatal(err)
	}
	if updated.Updated != 2 {
		t.Fatalf("disable reported %d updates, want 2 (unknown IDs persist harmlessly)", updated.Updated)
	}
	if err := json.Unmarshal(call("GET", "/api/nodes", nil, 200), &list); err != nil {
		t.Fatal(err)
	}
	for _, node := range list.Items {
		if node.ID == hongKong.ID && node.Enabled {
			t.Fatalf("disabled node is still listed as enabled: %+v", node)
		}
		if node.ID == japan.ID && !node.Enabled {
			t.Fatalf("healthy node is listed as disabled: %+v", node)
		}
	}
	for _, username := range []string{hongKong.Username, hongKong.Name} {
		if response, err := dial(username); err == nil {
			_ = response
			t.Fatalf("disabled node accepted a new SOCKS session as %q", username)
		}
	}
	if response, err := dial(japan.Username); err != nil || !bytes.Contains([]byte(response), []byte("through-sing-box")) {
		t.Fatalf("healthy node broke while a sibling was disabled: %q, %v", response, err)
	}
	if err := json.Unmarshal(call("POST", "/api/nodes/enabled", map[string]any{"ids": []string{hongKong.ID}, "enabled": true}, 200), &updated); err != nil {
		t.Fatal(err)
	}
	if updated.Updated != 1 {
		t.Fatalf("enable reported %d updates, want 1", updated.Updated)
	}
	if response, err := dial(hongKong.Username); err != nil || !bytes.Contains([]byte(response), []byte("through-sing-box")) {
		t.Fatalf("re-enabled node did not resolve again: %q, %v", response, err)
	}
}

// socksHop is a minimal SOCKS5 server standing in for an upstream proxy: it
// answers no-auth handshakes, records every CONNECT target and then pipes the
// connection, which lets a test prove which hops a dial actually traversed.
type socksHop struct {
	mu      sync.Mutex
	targets []string
}

func (h *socksHop) seen() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]string(nil), h.targets...)
}

func startSocksHop(t *testing.T) (*socksHop, string) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	hop := &socksHop{}
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
				header := make([]byte, 2)
				if _, err := io.ReadFull(conn, header); err != nil || header[0] != 5 {
					return
				}
				methods := make([]byte, int(header[1]))
				if _, err := io.ReadFull(conn, methods); err != nil {
					return
				}
				if _, err := conn.Write([]byte{5, 0}); err != nil {
					return
				}
				request := make([]byte, 4)
				if _, err := io.ReadFull(conn, request); err != nil || request[0] != 5 || request[1] != 1 {
					return
				}
				var address string
				switch request[3] {
				case 1:
					raw := make([]byte, 6)
					if _, err := io.ReadFull(conn, raw); err != nil {
						return
					}
					address = net.JoinHostPort(net.IP(raw[:4]).String(), strconv.Itoa(int(binary.BigEndian.Uint16(raw[4:]))))
				case 3:
					var length [1]byte
					if _, err := io.ReadFull(conn, length[:]); err != nil {
						return
					}
					raw := make([]byte, int(length[0])+2)
					if _, err := io.ReadFull(conn, raw); err != nil {
						return
					}
					address = net.JoinHostPort(string(raw[:length[0]]), strconv.Itoa(int(binary.BigEndian.Uint16(raw[length[0]:]))))
				case 4:
					raw := make([]byte, 18)
					if _, err := io.ReadFull(conn, raw); err != nil {
						return
					}
					address = net.JoinHostPort(net.IP(raw[:16]).String(), strconv.Itoa(int(binary.BigEndian.Uint16(raw[16:]))))
				default:
					return
				}
				hop.mu.Lock()
				hop.targets = append(hop.targets, address)
				hop.mu.Unlock()
				if _, err := conn.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
					return
				}
				_ = conn.SetDeadline(time.Time{})
				remote, err := net.Dial("tcp", address)
				if err != nil {
					return
				}
				defer remote.Close()
				go func() { _, _ = io.Copy(remote, conn) }()
				_, _ = io.Copy(conn, remote)
			}()
		}
	}()
	t.Cleanup(func() { _ = listener.Close() })
	return hop, listener.Addr().String()
}

// Chaining a node through another must make its dial traverse the whole chain:
// the entry node's SOCKS outbound dials through the hop node, which reaches the
// upstream proxy, which reaches the destination. Disabling the hop silently
// skips the chain (the entry still works, directly) and re-enabling restores it.
func TestAPIDetourChainsNodeThroughAnotherNode(t *testing.T) {
	second, secondAddr := startSocksHop(t)
	first, firstAddr := startSocksHop(t)
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "through-chain") }))
	defer target.Close()
	source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprintf(w, "proxies:\n- {name: 入口, type: socks5, server: 127.0.0.1, port: %s}\n- {name: 中转, type: socks5, server: 127.0.0.1, port: %s}\n", strings.Split(firstAddr, ":")[1], strings.Split(secondAddr, ":")[1])
	}))
	defer source.Close()
	opts := service.Options{DataDir: t.TempDir(), FetchTimeout: 3 * time.Second, RefreshInterval: time.Hour, DrainTimeout: time.Second, Factory: func(ctx context.Context, nodes []engine.Node) (engine.Engine, error) {
		return singbox.NewWithOptions(ctx, nodes, singbox.Options{})
	}, Version: "test"}
	manager, err := service.New(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	defer manager.Close()
	control := httptest.NewServer(api.New(manager, config.Config{}))
	defer control.Close()
	call := func(method, path string, payload any, want int) []byte {
		t.Helper()
		var buf bytes.Buffer
		if payload != nil {
			if err := json.NewEncoder(&buf).Encode(payload); err != nil {
				t.Fatal(err)
			}
		}
		req, err := http.NewRequest(method, control.URL+path, &buf)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		data, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode != want {
			t.Fatalf("%s %s: status %d, want %d: %s", method, path, resp.StatusCode, want, data)
		}
		return data
	}
	call("POST", "/api/subscriptions", domain.SubscriptionInput{Name: "机场A", URL: source.URL}, 201)
	var list domain.NodeList
	if err := json.Unmarshal(call("GET", "/api/nodes", nil, 200), &list); err != nil {
		t.Fatal(err)
	}
	var entry, middle domain.NodeInfo
	for _, node := range list.Items {
		switch {
		case strings.HasSuffix(node.Name, "入口"):
			entry = node
		case strings.HasSuffix(node.Name, "中转"):
			middle = node
		default:
			t.Fatalf("unexpected node: %+v", node)
		}
		if node.Detour != "" {
			t.Fatalf("fresh node reports a detour: %+v", node)
		}
	}
	if entry.ID == "" || middle.ID == "" {
		t.Fatalf("missing fixture nodes: %+v", list)
	}
	var updated struct {
		Updated int `json:"updated"`
	}
	if err := json.Unmarshal(call("POST", "/api/nodes/detour", map[string]any{"ids": []string{entry.ID}, "target": middle.ID}, 200), &updated); err != nil {
		t.Fatal(err)
	}
	if updated.Updated != 1 {
		t.Fatalf("detour reported %d updates, want 1", updated.Updated)
	}
	if err := json.Unmarshal(call("GET", "/api/nodes", nil, 200), &list); err != nil {
		t.Fatal(err)
	}
	for _, node := range list.Items {
		if node.ID == entry.ID && node.Detour != middle.ID {
			t.Fatalf("chained node does not report its detour: %+v", node)
		}
		if node.ID == middle.ID && node.Detour != "" {
			t.Fatalf("target node reports a detour: %+v", node)
		}
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	socksCtx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- socks.New(manager, socks.Config{}).Serve(socksCtx, listener) }()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()
	targetAddress := target.Listener.Addr().String()
	dial := func(username string) (string, error) {
		t.Helper()
		d, err := proxy.SOCKS5("tcp", listener.Addr().String(), &proxy.Auth{User: username, Password: "anything"}, &net.Dialer{Timeout: 3 * time.Second})
		if err != nil {
			return "", err
		}
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		conn, err := d.(proxy.ContextDialer).DialContext(ctx, "tcp", targetAddress)
		if err != nil {
			return "", err
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
		if _, err := io.WriteString(conn, "GET / HTTP/1.0\r\nHost: localhost\r\n\r\n"); err != nil {
			return "", err
		}
		response, err := io.ReadAll(conn)
		if err != nil {
			return "", err
		}
		return string(response), nil
	}
	if response, err := dial(entry.Username); err != nil || !bytes.Contains([]byte(response), []byte("through-chain")) {
		t.Fatalf("chained dial failed: %q, %v", response, err)
	}
	// The dial traversed entry → middle → upstream → target, in that order.
	if want := []string{firstAddr}; !reflect.DeepEqual(second.seen(), want) {
		t.Fatalf("hop saw %v, want %v", second.seen(), want)
	}
	if want := []string{targetAddress}; !reflect.DeepEqual(first.seen(), want) {
		t.Fatalf("upstream saw %v, want %v", first.seen(), want)
	}
	// Disabling the hop silently skips the chain: the entry still dials, but
	// directly, without traversing the hop again.
	if err := json.Unmarshal(call("POST", "/api/nodes/enabled", map[string]any{"ids": []string{middle.ID}, "enabled": false}, 200), &updated); err != nil {
		t.Fatal(err)
	}
	if response, err := dial(entry.Username); err != nil || !bytes.Contains([]byte(response), []byte("through-chain")) {
		t.Fatalf("entry stopped working while its hop was disabled: %q, %v", response, err)
	}
	if want := []string{firstAddr}; !reflect.DeepEqual(second.seen(), want) {
		t.Fatalf("disabled hop still carried traffic: %v", second.seen())
	}
	if err := json.Unmarshal(call("POST", "/api/nodes/enabled", map[string]any{"ids": []string{middle.ID}, "enabled": true}, 200), &updated); err != nil {
		t.Fatal(err)
	}
	if response, err := dial(entry.Username); err != nil || !bytes.Contains([]byte(response), []byte("through-chain")) {
		t.Fatalf("re-enabled hop did not restore the chain: %q, %v", response, err)
	}
	if want := []string{firstAddr, firstAddr}; !reflect.DeepEqual(second.seen(), want) {
		t.Fatalf("hop traffic after re-enable: %v, want %v", second.seen(), want)
	}
	// The upstream saw every dial: chained, direct (hop disabled), chained.
	if want := []string{targetAddress, targetAddress, targetAddress}; !reflect.DeepEqual(first.seen(), want) {
		t.Fatalf("upstream traffic after re-enable: %v, want %v", first.seen(), want)
	}
}

func authenticateOnly(t *testing.T, address, username string) net.Conn {
	t.Helper()
	conn, err := net.Dial("tcp", address)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	packet := append([]byte{5, 1, 2, 1, byte(len(username))}, []byte(username)...)
	packet = append(packet, 8)
	packet = append(packet, []byte("anything")...)
	if _, err := conn.Write(packet); err != nil {
		t.Fatal(err)
	}
	var replies [4]byte
	if _, err := io.ReadFull(conn, replies[:]); err != nil {
		t.Fatal(err)
	}
	if replies != [4]byte{5, 2, 1, 0} {
		t.Fatalf("SOCKS5 authentication failed: %v", replies)
	}
	return conn
}
