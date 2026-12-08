package parser

import (
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"onesocks/internal/domain"

	"gopkg.in/yaml.v3"
)

type clashInteger int

func (v *clashInteger) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind != yaml.ScalarNode || n.Tag != "!!int" && n.Tag != "!!str" {
		return errors.New("expected an integer")
	}
	number, err := strconv.Atoi(n.Value)
	if err == nil {
		*v = clashInteger(number)
	}
	return err
}

// clashScalar keeps any YAML scalar as text so numeric and quoted spellings of
// the same setting ("up: 50", "up: 50 Mbps") reach one normalization path.
type clashScalar string

func (v *clashScalar) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind != yaml.ScalarNode {
		return errors.New("expected a scalar")
	}
	*v = clashScalar(n.Value)
	return nil
}

// clashIgnored counts how many proxies carried a setting the translation
// deliberately drops, so parseClash can report one aggregated line per key
// instead of silently discarding wire settings it understands.
type clashIgnored map[string]int

func (w clashIgnored) add(key string) { w[key]++ }

type clashProxy struct {
	Name        string       `yaml:"name"`
	Type        string       `yaml:"type"`
	Server      string       `yaml:"server"`
	Port        clashInteger `yaml:"port"`
	Username    string       `yaml:"username"`
	Password    string       `yaml:"password"`
	UUID        string       `yaml:"uuid"`
	Cipher      string       `yaml:"cipher"`
	AlterID     clashInteger `yaml:"alterId"`
	Flow        string       `yaml:"flow"`
	UDP         *bool        `yaml:"udp"`
	UDPRelay    *bool        `yaml:"udp-relay"`
	PacketAddr  bool         `yaml:"packet-addr"`
	XUDP        bool         `yaml:"xudp"`
	Network     string       `yaml:"network"`
	TLS         bool         `yaml:"tls"`
	SNI         string       `yaml:"sni"`
	ServerName  string       `yaml:"servername"`
	Insecure    bool         `yaml:"skip-cert-verify"`
	ALPN        []string     `yaml:"alpn"`
	Fingerprint string       `yaml:"client-fingerprint"`
	Reality     *struct {
		PublicKey string               `yaml:"public-key"`
		ShortID   string               `yaml:"short-id"`
		Extra     map[string]yaml.Node `yaml:",inline"`
	} `yaml:"reality-opts"`
	WS *struct {
		Path                string               `yaml:"path"`
		Headers             map[string]string    `yaml:"headers"`
		MaxEarlyData        clashInteger         `yaml:"max-early-data"`
		EarlyDataHeaderName string               `yaml:"early-data-header-name"`
		HTTPUpgrade         bool                 `yaml:"v2ray-http-upgrade"`
		HTTPUpgradeFastOpen bool                 `yaml:"v2ray-http-upgrade-fast-open"`
		Extra               map[string]yaml.Node `yaml:",inline"`
	} `yaml:"ws-opts"`
	GRPC *struct {
		ServiceName string               `yaml:"grpc-service-name"`
		Extra       map[string]yaml.Node `yaml:",inline"`
	} `yaml:"grpc-opts"`
	H2 *struct {
		Host  []string             `yaml:"host"`
		Path  string               `yaml:"path"`
		Extra map[string]yaml.Node `yaml:",inline"`
	} `yaml:"h2-opts"`
	Plugin            string               `yaml:"plugin"`
	PluginOpts        map[string]any       `yaml:"plugin-opts"`
	UDPOverTCP        bool                 `yaml:"udp-over-tcp"`
	UDPOverTCPVersion clashInteger         `yaml:"udp-over-tcp-version"`
	Obfs              string               `yaml:"obfs"`
	ObfsPassword      string               `yaml:"obfs-password"`
	ObfsPasswordCamel string               `yaml:"obfsPassword"`
	Up                clashScalar          `yaml:"up"`
	Down              clashScalar          `yaml:"down"`
	Ports             clashScalar          `yaml:"ports"`
	MPort             clashScalar          `yaml:"mport"`
	HopInterval       clashScalar          `yaml:"hop-interval"`
	HopIntervalCamel  clashScalar          `yaml:"hopInterval"`
	AuthStr           clashScalar          `yaml:"auth-str"`
	AuthStrSnake      clashScalar          `yaml:"auth_str"`
	AuthLegacy        clashScalar          `yaml:"auth"`
	Protocol          string               `yaml:"protocol"`
	PSK               string               `yaml:"psk"`
	SnellVersion      clashInteger         `yaml:"version"`
	ObfsHost          string               `yaml:"obfs-host"`
	Congestion        string               `yaml:"congestion-controller"`
	CongestionSnake   string               `yaml:"congestion_control"`
	CongestionDashed  string               `yaml:"congestion-control"`
	UDPRelayMode      string               `yaml:"udp-relay-mode"`
	ReduceRTT         bool                 `yaml:"reduce-rtt"`
	DisableSNI        bool                 `yaml:"disable-sni"`
	PacketEncoding    string               `yaml:"packet-encoding"`
	IdleCheck         string               `yaml:"idle-session-check-interval"`
	IdleTimeout       string               `yaml:"idle-session-timeout"`
	MinIdle           clashInteger         `yaml:"min-idle-session"`
	TFO               bool                 `yaml:"tfo"`
	MPTCP             bool                 `yaml:"mptcp"`
	Interface         string               `yaml:"interface-name"`
	RoutingMark       clashInteger         `yaml:"routing-mark"`
	IPVersion         string               `yaml:"ip-version"`
	DialerProxy       string               `yaml:"dialer-proxy"`
	Extra             map[string]yaml.Node `yaml:",inline"`
}

func parseClash(data []byte, _ []string) (domain.ParseResult, error) {
	var result domain.ParseResult
	var doc struct {
		Proxies     []yaml.Node `yaml:"proxies"`
		Fingerprint string      `yaml:"global-client-fingerprint"`
		Providers   yaml.Node   `yaml:"proxy-providers"`
	}
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	if err := decoder.Decode(&doc); err != nil {
		return result, errors.New("invalid Clash subscription YAML")
	}
	if err := decoder.Decode(new(yaml.Node)); err != io.EOF {
		return result, errors.New("Clash subscription must contain one YAML document")
	}
	if doc.Proxies == nil {
		if doc.Providers.Kind != 0 {
			return result, errors.New("Clash subscription has no proxies; use a proxy-provider's subscription URL directly")
		}
		return result, errors.New("unrecognized subscription format: expected URI list, sing-box outbounds or Clash proxies")
	}
	ignored := clashIgnored{}
	for i, entry := range doc.Proxies {
		var proxy clashProxy
		var node domain.NodeSpec
		err := entry.Decode(&proxy)
		if err != nil {
			// YAML decoder errors can include passwords or the original source.
			err = errors.New("invalid Clash proxy fields")
		} else {
			proxy.Fingerprint = cmp.Or(proxy.Fingerprint, doc.Fingerprint)
			node, err = proxy.node(ignored)
		}
		appendNode(&result, node, err, i)
	}
	for _, key := range slices.Sorted(maps.Keys(ignored)) {
		result.Warnings = append(result.Warnings, fmt.Sprintf("ignored Clash proxy option %q on %d proxies", key, ignored[key]))
	}
	if doc.Providers.Kind != 0 {
		result.Warnings = append(result.Warnings, "Clash proxy-provider references were not fetched; only the proxies list was imported")
	}
	return finish(result)
}

func (p clashProxy) node(ignored clashIgnored) (domain.NodeSpec, error) {
	var zero domain.NodeSpec
	typ := p.Type
	switch typ {
	case "ss":
		typ = "shadowsocks"
	case "hy2":
		typ = "hysteria2"
	case "socks5":
		typ = "socks"
	}
	if !supported[typ] {
		return zero, errors.New("unsupported Clash proxy protocol")
	}
	if p.Server == "" || p.Port < 1 || p.Port > 65535 {
		return zero, errors.New("invalid Clash proxy server or port")
	}
	if p.DialerProxy != "" {
		return zero, errors.New("Clash dialer-proxy chains cannot be imported independently")
	}
	if p.Reality != nil {
		for key := range p.Reality.Extra {
			if key == "spider-x" {
				continue // probing hint only; sing-box derives it server-side
			}
			return zero, fmt.Errorf("unsupported Clash Reality option %q", key)
		}
	}
	if p.WS != nil && len(p.WS.Extra) > 0 {
		return zero, errors.New("unsupported Clash WebSocket option")
	}
	if p.GRPC != nil && len(p.GRPC.Extra) > 0 {
		return zero, errors.New("unsupported Clash gRPC option")
	}
	if p.H2 != nil {
		for key := range p.H2.Extra {
			return zero, fmt.Errorf("unsupported Clash h2 transport option %q", key)
		}
	}
	if len(p.PluginOpts) > 0 && p.Plugin == "" {
		return zero, errors.New("Clash plugin options require a plugin")
	}
	// Ignore display metadata, but never silently discard unfamiliar wire settings.
	for key := range p.Extra {
		switch key {
		case "icon", "benchmark-url", "benchmark-timeout":
		case "smux", "smux-opts":
			// Multiplexing is negotiated per connection by sing-box, not by the
			// subscription; dropping it keeps the node importable.
			ignored.add(key)
		case "token":
			if typ == "tuic" {
				return zero, errors.New("tuic v4 token authentication is not supported")
			}
			return zero, fmt.Errorf("unsupported Clash proxy option %q", key)
		default:
			return zero, fmt.Errorf("unsupported Clash proxy option %q", key)
		}
	}
	obj := map[string]any{"type": typ, "server": p.Server, "server_port": int(p.Port)}
	switch typ {
	case "shadowsocks":
		obj["method"], obj["password"] = p.Cipher, p.Password
		if p.TLS && p.Plugin == "v2ray-plugin" && p.PluginOpts["tls"] == nil {
			// Legacy Clash put the TLS switch on the proxy instead of the plugin.
			opts := maps.Clone(p.PluginOpts)
			if opts == nil {
				opts = map[string]any{}
			}
			opts["tls"] = true
			p.PluginOpts = opts
		} else if p.TLS && p.Plugin != "v2ray-plugin" {
			// mihomo ignores a bare tls switch that no TLS-capable plugin uses.
			ignored.add("tls")
		}
		if p.Plugin != "" {
			plugin, options, err := clashPlugin(p.Plugin, p.PluginOpts)
			if err != nil {
				return zero, err
			}
			obj["plugin"], obj["plugin_opts"] = plugin, options
		}
		if p.UDPOverTCP {
			obj["udp_over_tcp"] = map[string]any{"enabled": true, "version": int(cmp.Or(p.UDPOverTCPVersion, 2))}
		}
	case "vmess", "vless":
		obj["uuid"] = p.UUID
		if typ == "vmess" {
			obj["security"], obj["alter_id"] = cmp.Or(p.Cipher, "auto"), int(p.AlterID)
		} else if p.Flow != "" {
			obj["flow"] = p.Flow
		}
		if p.PacketAddr && p.XUDP {
			return zero, errors.New("conflicting Clash UDP packet encodings")
		}
		if p.PacketAddr {
			obj["packet_encoding"] = "packetaddr"
		}
		if p.XUDP {
			obj["packet_encoding"] = "xudp"
		}
		if p.PacketEncoding != "" {
			obj["packet_encoding"] = p.PacketEncoding
		}
	case "trojan", "anytls":
		obj["password"] = p.Password
	case "socks":
		// sing-box's SOCKS outbound carries no TLS options at all.
		if p.TLS || p.Reality != nil {
			return zero, errors.New("sing-box socks outbound has no TLS option")
		}
		obj["username"], obj["password"] = p.Username, p.Password
	case "http":
		obj["username"], obj["password"] = p.Username, p.Password
	case "snell":
		// The kernel requires an explicit version and accepts only 4 or 6.
		switch version := int(p.SnellVersion); version {
		case 0:
			obj["version"] = 4
		case 4, 6:
			obj["version"] = version
		default:
			return zero, errors.New("Clash Snell version must be 4 or 6")
		}
		obj["psk"] = p.PSK
		switch mode := p.Obfs; mode {
		case "", "none":
		case "http", "tls":
			obj["obfs_mode"] = mode
		default:
			return zero, errors.New("Clash Snell obfs mode must be http or tls")
		}
		if p.ObfsHost != "" {
			obj["obfs_host"] = p.ObfsHost
		}
	case "tuic":
		obj["uuid"], obj["password"] = p.UUID, p.Password
		if controller := p.congestionControl(); controller != "" {
			switch controller {
			case "cubic", "new_reno", "bbr":
				obj["congestion_control"] = controller
			default:
				return zero, errors.New("Clash TUIC congestion controller must be cubic, new_reno or bbr")
			}
		}
		if mode := p.UDPRelayMode; mode != "" {
			switch mode {
			case "native", "quic":
				obj["udp_relay_mode"] = mode
			default:
				return zero, errors.New("Clash TUIC UDP relay mode must be native or quic")
			}
		}
		if p.ReduceRTT {
			obj["zero_rtt_handshake"] = true
		}
		if p.UDPRelay != nil && !*p.UDPRelay {
			obj["network"] = "tcp"
		}
	case "hysteria":
		if auth := p.authString(); auth != "" {
			obj["auth_str"] = auth
		}
		if p.Protocol != "" && p.Protocol != "udp" {
			return zero, errors.New("Clash Hysteria protocol must be udp")
		}
		if p.Obfs != "" {
			obj["obfs"] = p.Obfs
		}
		if err := p.addBandwidth(obj); err != nil {
			return zero, err
		}
		if err := p.addPortHopping(obj); err != nil {
			return zero, err
		}
	case "hysteria2":
		obj["password"] = p.Password
		switch obfs := strings.ToLower(strings.TrimSpace(p.Obfs)); obfs {
		case "", "none":
		case "salamander", "gecko":
			password := p.obfsPassword()
			if password == "" {
				return zero, errors.New("Clash Hysteria2 obfs requires a password")
			}
			obj["obfs"] = map[string]any{"type": obfs, "password": password}
		default:
			return zero, errors.New("unsupported Clash Hysteria2 obfuscation")
		}
		if err := p.addBandwidth(obj); err != nil {
			return zero, err
		}
		if err := p.addPortHopping(obj); err != nil {
			return zero, err
		}
	}
	if p.UDP != nil && !*p.UDP {
		if typ == "anytls" {
			return zero, errors.New("AnyTLS UDP disabling cannot be translated")
		}
		obj["network"] = "tcp"
	}
	if typ == "anytls" {
		obj["min_idle_session"] = int(p.MinIdle)
		for field, value := range map[string]string{"idle_session_check_interval": p.IdleCheck, "idle_session_timeout": p.IdleTimeout} {
			if value == "" {
				continue
			}
			if _, err := strconv.Atoi(value); err == nil {
				value += "s"
			}
			if _, err := time.ParseDuration(value); err != nil {
				return zero, errors.New("invalid Clash AnyTLS session interval")
			}
			obj[field] = value
		}
	}
	if err := p.addTLS(obj, typ); err != nil {
		return zero, err
	}
	if err := p.addTransport(obj, typ); err != nil {
		return zero, err
	}
	if p.TFO {
		obj["tcp_fast_open"] = true
	}
	if p.MPTCP {
		obj["tcp_multi_path"] = true
	}
	if p.Interface != "" {
		obj["bind_interface"] = p.Interface
	}
	if p.RoutingMark != 0 {
		obj["routing_mark"] = int(p.RoutingMark)
	}
	if p.IPVersion != "" && p.IPVersion != "dual" {
		strategy := map[string]string{"ipv4": "ipv4_only", "ipv6": "ipv6_only", "ipv4-prefer": "prefer_ipv4", "ipv6-prefer": "prefer_ipv6"}[p.IPVersion]
		if strategy == "" {
			return zero, errors.New("unsupported Clash IP version")
		}
		obj["domain_resolver"] = map[string]any{"server": "bootstrap", "strategy": strategy}
	}
	return makeNode(p.Name, obj)
}

// addBandwidth translates the hysteria bandwidth settings shared by both
// protocol versions.
func (p clashProxy) addBandwidth(obj map[string]any) error {
	for field, value := range map[string]clashScalar{"up_mbps": p.Up, "down_mbps": p.Down} {
		if value == "" {
			continue
		}
		mbps, err := clashBandwidth(value)
		if err != nil {
			return err
		}
		obj[field] = mbps
	}
	return nil
}

// addPortHopping translates the shared hysteria port-hopping block into
// sing-box server_ports plus a hop interval.
func (p clashProxy) addPortHopping(obj map[string]any) error {
	if ranges := p.serverPorts(); ranges != "" {
		list, err := clashServerPorts(ranges)
		if err != nil {
			return err
		}
		obj["server_ports"] = list
	}
	interval, err := clashHopInterval(p.hopInterval())
	if err != nil {
		return err
	}
	if interval != "" {
		obj["hop_interval"] = interval
	}
	return nil
}

// authString resolves the hysteria authentication string across its spellings.
func (p clashProxy) authString() string {
	return cmp.Or(string(p.AuthStr), string(p.AuthStrSnake), string(p.AuthLegacy))
}

// serverPorts resolves the port-hopping list across its spellings.
func (p clashProxy) serverPorts() string {
	return cmp.Or(string(p.Ports), string(p.MPort))
}

// hopInterval resolves the port-hopping interval across its spellings.
func (p clashProxy) hopInterval() string {
	return cmp.Or(string(p.HopInterval), string(p.HopIntervalCamel))
}

// obfsPassword resolves the Hysteria2 obfuscation password across its spellings.
func (p clashProxy) obfsPassword() string {
	return cmp.Or(p.ObfsPassword, p.ObfsPasswordCamel)
}

// congestionControl resolves the TUIC congestion controller across its spellings.
func (p clashProxy) congestionControl() string {
	return cmp.Or(p.Congestion, p.CongestionSnake, p.CongestionDashed)
}

// clashBandwidth converts a Clash bandwidth value ("50", "50 Mbps") into Mbps.
func clashBandwidth(value clashScalar) (int, error) {
	mbps := strings.TrimSuffix(strings.ToLower(strings.ReplaceAll(string(value), " ", "")), "mbps")
	n, err := strconv.Atoi(mbps)
	if err != nil || n <= 0 {
		return 0, errors.New("Clash bandwidth must be a positive integer in Mbps")
	}
	return n, nil
}

// clashServerPorts converts a Clash port-hopping list into sing-box server_ports;
// portRangeList already widens single ports to ranges for the kernel.
func clashServerPorts(ranges string) ([]any, error) {
	list, err := portRangeList(ranges)
	if err != nil {
		return nil, errors.New("invalid Clash port hopping range")
	}
	return list, nil
}

// clashHopInterval turns a port-hopping interval ("10", "10s") into a sing-box duration.
func clashHopInterval(value string) (string, error) {
	if value == "" {
		return "", nil
	}
	if n, err := strconv.Atoi(value); err == nil {
		value = strconv.Itoa(n) + "s"
	}
	duration, err := time.ParseDuration(value)
	if err != nil || duration <= 0 {
		return "", errors.New("invalid Clash port hopping interval")
	}
	return value, nil
}
