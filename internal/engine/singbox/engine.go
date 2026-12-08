package singbox

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"slices"
	"sync"
	"time"

	"onesocks/internal/engine"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/certificate"
	"github.com/sagernet/sing-box/adapter/endpoint"
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/adapter/outbound"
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
	"github.com/sagernet/sing-box/protocol/snell"
	"github.com/sagernet/sing-box/protocol/socks"
	"github.com/sagernet/sing-box/protocol/trojan"
	"github.com/sagernet/sing-box/protocol/tuic"
	"github.com/sagernet/sing-box/protocol/vless"
	"github.com/sagernet/sing-box/protocol/vmess"
	"github.com/sagernet/sing-box/protocol/wireguard"
	"github.com/sagernet/sing/common"
	boxjson "github.com/sagernet/sing/common/json"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// Context registers only the protocols used by OneSocks. Direct is an internal
// transport dependency, never exposed as a selectable subscription node.
func Context(ctx context.Context) context.Context {
	in := inbound.NewRegistry()
	shadowsocks.RegisterInbound(in)
	trojan.RegisterInbound(in)
	vless.RegisterInbound(in)
	vmess.RegisterInbound(in)
	hysteria2.RegisterInbound(in)
	anytls.RegisterInbound(in)
	boxhttp.RegisterInbound(in)
	socks.RegisterInbound(in)
	out := outbound.NewRegistry()
	direct.RegisterOutbound(out)
	boxhttp.RegisterOutbound(out)
	socks.RegisterOutbound(out)
	shadowsocks.RegisterOutbound(out)
	trojan.RegisterOutbound(out)
	vless.RegisterOutbound(out)
	vmess.RegisterOutbound(out)
	hysteria2.RegisterOutbound(out)
	hysteria.RegisterOutbound(out)
	tuic.RegisterOutbound(out)
	snell.RegisterOutbound(out)
	anytls.RegisterOutbound(out)
	endpoints := endpoint.NewRegistry()
	// WireGuard is endpoint-only since sing-box 1.12; the outbound manager
	// resolves endpoint tags through the same lookup as protocol outbounds.
	wireguard.RegisterEndpoint(endpoints)
	dnsRegistry := dns.NewTransportRegistry()
	local.RegisterTransport(dnsRegistry)
	return box.Context(ctx, in, out, endpoints, dnsRegistry, boxservice.NewRegistry(), certificate.NewRegistry())
}

type Engine struct {
	box       *box.Box
	halfClose map[string]bool
	once      sync.Once
	err       error
}

type Options struct {
	// OutboundInterface pins proxy connections and bootstrap DNS to this
	// interface through sing-box's native socket binding. Empty uses defaults.
	OutboundInterface string
	NodeIPPreference  string
}

func NewWithOptions(ctx context.Context, nodes []engine.Node, opts Options) (engine.Engine, error) {
	var domainResolver any = "bootstrap"
	switch opts.NodeIPPreference {
	case "", "auto":
	case "ipv4", "ipv6":
		domainResolver = map[string]any{"server": "bootstrap", "strategy": "prefer_" + opts.NodeIPPreference}
	default:
		return nil, fmt.Errorf("node IP preference must be auto, ipv4 or ipv6")
	}
	if opts.OutboundInterface != "" {
		if _, err := net.InterfaceByName(opts.OutboundInterface); err != nil {
			return nil, fmt.Errorf("outbound interface %q: %w", opts.OutboundInterface, err)
		}
	}
	ctx = Context(ctx)
	rawOutbounds := make([]json.RawMessage, 0, len(nodes))
	var rawEndpoints []json.RawMessage
	halfClose := make(map[string]bool, len(nodes))
	addresses := newLocalAddressSet()
	for _, node := range nodes {
		var obj map[string]any
		if err := json.Unmarshal(node.Outbound, &obj); err != nil {
			return nil, fmt.Errorf("invalid outbound JSON")
		}
		protocol, _ := obj["type"].(string)
		// These protocols wrap a single underlying TCP/TLS connection when no
		// transport or multiplexing is used. Never unwrap shared transports.
		_, hasTransport := obj["transport"]
		rawTCP := protocol == "shadowsocks" || protocol == "vless" || protocol == "trojan" || protocol == "vmess"
		halfClose[node.ID] = rawTCP && obj["plugin"] == nil && (!hasTransport || obj["transport"] == nil)
		obj["tag"] = node.ID
		if opts.NodeIPPreference == "ipv4" || opts.NodeIPPreference == "ipv6" {
			obj["domain_resolver"] = domainResolver
			delete(obj, "domain_strategy")
		}
		if opts.OutboundInterface != "" {
			obj["bind_interface"] = opts.OutboundInterface
		}
		if protocol == "wireguard" {
			// sing-box 1.12 moved WireGuard to the endpoints array; peer and
			// address fields keep their endpoint schema.
			if err := addresses.dedupe(obj); err != nil {
				return nil, err
			}
		}
		b, err := json.Marshal(obj)
		if err != nil {
			return nil, err
		}
		if protocol == "wireguard" {
			rawEndpoints = append(rawEndpoints, b)
		} else {
			rawOutbounds = append(rawOutbounds, b)
		}
	}
	// Bootstrap DNS is explicit; final destinations remain domain addresses and
	// are passed to the selected proxy protocol rather than resolved by OneSocks.
	bootstrap := map[string]any{"type": "local", "tag": "bootstrap"}
	route := map[string]any{"default_domain_resolver": domainResolver}
	if opts.OutboundInterface != "" {
		bootstrap["bind_interface"] = opts.OutboundInterface
		bootstrap["prefer_go"] = true
		route["default_interface"] = opts.OutboundInterface
	}
	logOptions := map[string]any{"disabled": true}
	if os.Getenv("ONESOCKS_ENGINE_DEBUG") == "1" {
		logOptions = map[string]any{"level": "debug"}
	}
	raw := map[string]any{
		"log":       logOptions,
		"dns":       map[string]any{"servers": []any{bootstrap}},
		"route":     route,
		"outbounds": rawOutbounds,
	}
	if len(rawEndpoints) > 0 {
		raw["endpoints"] = rawEndpoints
	}
	data, err := json.Marshal(raw)
	if err != nil {
		return nil, err
	}
	var options option.Options
	if err = boxjson.UnmarshalContext(ctx, data, &options); err != nil {
		return nil, fmt.Errorf("outbound configuration rejected: %w", err)
	}
	instance, err := box.New(box.Options{Context: ctx, Options: options})
	if err != nil {
		return nil, err
	}
	if err = instance.Start(); err != nil {
		_ = instance.Close()
		return nil, err
	}
	return &Engine{box: instance, halfClose: halfClose}, nil
}

// Local-address uniqueness lives in the engine because only it sees every
// node across subscriptions. Each Cloudflare WARP registration receives the
// same 172.16.0.2/32 tunnel address, and WireGuard devices sharing one
// instance cannot repeat a local address, so colliding IPv4 addresses are
// re-slotted into a private range while duplicate IPv6 addresses are dropped
// (an IPv4-only tunnel still carries IPv4 destinations through the peer NAT).
const (
	localAddressSlotBase = 3   // first free slot after 172.16.0.2
	localAddressSlotMax  = 254 // last usable host in 172.16.0.0/16 slots
)

type localAddressSet struct {
	seen map[string]bool
	next int
}

func newLocalAddressSet() *localAddressSet {
	return &localAddressSet{seen: map[string]bool{}, next: localAddressSlotBase}
}

func (s *localAddressSet) dedupe(obj map[string]any) error {
	addresses, _ := obj["address"].([]any)
	unique := make([]any, 0, len(addresses))
	for _, entry := range addresses {
		text, _ := entry.(string)
		ip, _, err := net.ParseCIDR(text)
		if err != nil {
			unique = append(unique, text)
			continue
		}
		key := "6/" + ip.String()
		isIPv4 := ip.To4() != nil
		if isIPv4 {
			key = "4/" + ip.String()
		}
		if !s.seen[key] {
			s.seen[key] = true
			unique = append(unique, text)
			continue
		}
		if isIPv4 {
			if s.next > localAddressSlotMax {
				return fmt.Errorf("wireguard endpoints exceed the colliding local address slots")
			}
			unique = append(unique, fmt.Sprintf("172.16.%d.2/32", s.next))
			s.next++
		}
	}
	obj["address"] = unique
	return nil
}

func (e *Engine) DialContext(ctx context.Context, nodeID, network, address string) (net.Conn, error) {
	if network != "tcp" && network != "udp" {
		return nil, fmt.Errorf("unsupported network: %s", network)
	}
	out, ok := e.box.Outbound().Outbound(nodeID)
	if !ok {
		return nil, fmt.Errorf("node not found")
	}
	if !slices.Contains(out.Network(), network) {
		return nil, fmt.Errorf("node does not support %s", network)
	}
	if _, _, err := net.SplitHostPort(address); err != nil {
		return nil, err
	}
	conn, err := out.DialContext(ctx, network, M.ParseSocksaddr(address))
	if err != nil {
		return nil, err
	}
	// Flush deferred TCP handshakes for server-first protocols such as SSH.
	// UDP writes are payload and must never be used as handshake probes.
	if network == "tcp" && N.NeedHandshakeForWrite(conn) {
		if deadline, ok := ctx.Deadline(); ok {
			_ = conn.SetWriteDeadline(deadline)
		}
		stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
		_, err = conn.Write(nil)
		stop()
		_ = conn.SetWriteDeadline(time.Time{})
		if err != nil {
			_ = conn.Close()
			return nil, err
		}
	}
	if err = ctx.Err(); err != nil {
		_ = conn.Close()
		return nil, err
	}
	if network == "tcp" && e.halfClose[nodeID] {
		mux, multiplexed := out.(adapter.OutboundWithMultiplex)
		if !multiplexed || !mux.MultiplexEnabled() {
			if writer, ok := common.Cast[interface{ CloseWrite() error }](conn); ok {
				return &halfCloseConn{Conn: conn, writer: writer}, nil
			}
		}
	}
	return conn, nil
}

type halfCloseConn struct {
	net.Conn
	writer interface{ CloseWrite() error }
}

func (c *halfCloseConn) CloseWrite() error { return c.writer.CloseWrite() }

func (e *Engine) Close() error { e.once.Do(func() { e.err = e.box.Close() }); return e.err }
