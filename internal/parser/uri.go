package parser

import (
	"cmp"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"onesocks/internal/domain"
)

// parseURI parses one share link. The second return value lists the query
// parameters the node did not consume, so the document layer can warn about
// provider extensions this translator does not understand; see uriQuery.
func parseURI(raw string) (domain.NodeSpec, []string, error) {
	switch {
	case strings.HasPrefix(raw, "ss://"):
		spec, err := ssURI(raw)
		return spec, nil, err
	case strings.HasPrefix(raw, "vmess://"):
		return vmessURI(raw)
	}
	u, err := url.Parse(raw)
	if err != nil {
		return domain.NodeSpec{}, nil, errors.New("invalid node URI")
	}
	switch u.Scheme {
	case "http", "https", "socks5", "socks5h", "socks":
		spec, err := proxyURI(u)
		return spec, nil, err
	}
	typ := u.Scheme
	if typ == "hy2" {
		typ = "hysteria2"
	}
	if !supported[typ] {
		return domain.NodeSpec{}, nil, fmt.Errorf("unsupported URI protocol %q", u.Scheme)
	}
	if u.Path != "" && u.Path != "/" {
		return domain.NodeSpec{}, nil, errors.New("unexpected URI path")
	}
	port := 443
	if u.Port() != "" {
		port, err = strconv.Atoi(u.Port())
		if err != nil {
			return domain.NodeSpec{}, nil, errors.New("invalid server port")
		}
	}
	if u.User == nil {
		return domain.NodeSpec{}, nil, errors.New("missing node credentials")
	}
	tracker := newURIQuery(u.RawQuery)
	if typ == "wireguard" {
		spec, err := wireguardURI(u, tracker, port)
		if err != nil {
			return domain.NodeSpec{}, nil, err
		}
		return spec, tracker.unconsumed(), nil
	}
	obj := map[string]any{"type": typ, "server": u.Hostname(), "server_port": port}
	switch typ {
	case "vless":
		if _, present := u.User.Password(); present {
			return domain.NodeSpec{}, nil, errors.New("invalid VLESS URI credentials")
		}
		obj["uuid"] = u.User.Username()
		if err := tracker.vlessParams(obj, true); err != nil {
			return domain.NodeSpec{}, nil, err
		}
	case "tuic":
		obj["uuid"] = u.User.Username()
		if password, present := u.User.Password(); present {
			obj["password"] = password
		}
		if err := tracker.tuicParams(obj); err != nil {
			return domain.NodeSpec{}, nil, err
		}
	case "hysteria2":
		// Hysteria2 links authenticate with the first credential component;
		// "hy2://:secret@host" means the secret is the password component.
		password := u.User.Username()
		if password == "" {
			if secret, present := u.User.Password(); present {
				password = secret
			}
		}
		obj["password"] = password
		if err := tracker.hysteria2Params(obj); err != nil {
			return domain.NodeSpec{}, nil, err
		}
	default:
		password := u.User.Username()
		if suffix, present := u.User.Password(); present {
			password += ":" + suffix
		}
		obj["password"] = password
	}
	if typ == "anytls" {
		for _, field := range []string{"idle_session_check_interval", "idle_session_timeout", "min_idle_session"} {
			if value := tracker.get(field, strings.ReplaceAll(field, "_", "-")); value != "" {
				obj[field] = value
			}
		}
	}
	if tracker.get("pinSHA256") != "" {
		return domain.NodeSpec{}, nil, errors.New("certificate pinning URI parameter cannot be translated")
	}
	defaultSecurity := "tls"
	if typ == "vless" {
		defaultSecurity = "none"
	}
	security, err := tracker.resolveSecurity(defaultSecurity)
	if err != nil {
		return domain.NodeSpec{}, nil, err
	}
	if typ == "tuic" && security == "none" {
		// TUIC rides QUIC, so its links cannot opt out of TLS.
		security = "tls"
	}
	tls, err := uriTLS(tracker.values, security)
	if err != nil {
		return domain.NodeSpec{}, nil, err
	}
	if tls != nil {
		if typ == "tuic" && tracker.has("disable-sni", "disable_sni") {
			tls["disable_sni"] = tracker.getBool("disable-sni", "disable_sni")
		}
		obj["tls"] = tls
	}
	transport, err := uriTransport(tracker.values)
	if err != nil {
		return domain.NodeSpec{}, nil, err
	}
	if transport != nil {
		obj["transport"] = transport
	}
	spec, err := makeNode(cmp.Or(u.Fragment, tracker.get("remarks"), tracker.get("name")), obj)
	if err != nil {
		return domain.NodeSpec{}, nil, err
	}
	return spec, tracker.unconsumed(), nil
}

// uriQuery tracks which query parameters a URI parser examined. Keys it never
// touched are surfaced as document-level warnings, so silent provider
// extensions stay visible instead of vanishing without a trace.
type uriQuery struct {
	values   url.Values
	consumed map[string]bool
}

// newURIQuery decodes a raw query. A malformed pair only loses that pair:
// the parameters that did decode stay usable and the tracker simply never
// hears about the rest.
func newURIQuery(rawQuery string) *uriQuery {
	values, _ := url.ParseQuery(rawQuery)
	return &uriQuery{values: values, consumed: map[string]bool{}}
}

// get returns the first value among the given names, matching keys
// case-insensitively and marking every matching key as consumed.
func (q *uriQuery) get(key string, aliases ...string) string {
	value := ""
	for _, name := range append([]string{key}, aliases...) {
		for queryKey, values := range q.values {
			if len(values) == 0 || !strings.EqualFold(queryKey, name) {
				continue
			}
			q.consumed[strings.ToLower(queryKey)] = true
			if value == "" {
				value = values[0]
			}
		}
	}
	return value
}

// getBool reads a boolean parameter; see parseURIFlag for the accepted
// spellings. An absent or malformed parameter reads as false.
func (q *uriQuery) getBool(key string, aliases ...string) bool {
	enabled, _ := parseURIFlag(q.get(key, aliases...))
	return enabled
}

// has reports whether any of the named parameters is present, marking every
// matching key as consumed.
func (q *uriQuery) has(key string, aliases ...string) bool {
	present := false
	for _, name := range append([]string{key}, aliases...) {
		for queryKey := range q.values {
			if strings.EqualFold(queryKey, name) {
				q.consumed[strings.ToLower(queryKey)] = true
				present = true
			}
		}
	}
	return present
}

// unconsumed lists the query keys the parser never examined, sorted.
func (q *uriQuery) unconsumed() []string {
	var keys []string
	for key := range q.values {
		if !q.consumed[strings.ToLower(key)] {
			keys = append(keys, key)
		}
	}
	slices.Sort(keys)
	return keys
}

// resolveSecurity maps the security parameter plus the Reality keys onto
// "none", "tls" or "reality"; defaultSecurity applies when the link is silent.
// A Reality public key on a link that stays silent about security selects
// Reality, which is how providers emit those parameters.
func (q *uriQuery) resolveSecurity(defaultSecurity string) (string, error) {
	mode := strings.ToLower(strings.TrimSpace(q.get("security")))
	silent := mode == ""
	realityKey := q.get("pbk", "publicKey", "public-key") != ""
	switch mode {
	case "":
		mode = defaultSecurity
	case "none":
		mode = "none"
	case "tls", "true", "1":
		mode = "tls"
	case "reality":
	case "xtls":
		return "", errors.New("security=xtls is not supported")
	default:
		return "", fmt.Errorf("unsupported URI TLS security mode %q", mode)
	}
	if silent && realityKey {
		mode = "reality"
	}
	return mode, nil
}

// vlessParams maps the VLESS-family parameters shared by VLESS share links and
// the vmess AEAD URL form. Wire encryption has no sing-box equivalent, so any
// value beyond the no-op spellings is rejected rather than silently discarded.
func (q *uriQuery) vlessParams(obj map[string]any, withFlow bool) error {
	if withFlow {
		if flow := q.get("flow"); flow != "" {
			obj["flow"] = flow
		}
	}
	encryption := q.get("encryption")
	switch strings.ToLower(encryption) {
	case "", "none", "auto":
	default:
		return fmt.Errorf("unsupported URI encryption %q", encryption)
	}
	if encoding := q.get("packetEncoding", "packet-encoding", "packet_encoding"); encoding != "" {
		obj["packet_encoding"] = encoding
	}
	return nil
}

// tuicParams maps the TUIC-specific query parameters.
func (q *uriQuery) tuicParams(obj map[string]any) error {
	if control := strings.ToLower(q.get("congestion_control", "congestion-control", "congestion_controller")); control != "" {
		switch control {
		case "cubic", "new_reno", "bbr":
			obj["congestion_control"] = control
		default:
			return fmt.Errorf("unsupported TUIC congestion control %q", control)
		}
	}
	if relay := strings.ToLower(q.get("udp_relay_mode", "udp-relay-mode")); relay != "" {
		switch relay {
		case "native", "quic":
			obj["udp_relay_mode"] = relay
		default:
			return fmt.Errorf("unsupported TUIC UDP relay mode %q", relay)
		}
	}
	if q.has("reduce_rtt", "reduce-rtt") {
		obj["zero_rtt_handshake"] = q.getBool("reduce_rtt", "reduce-rtt")
	}
	if q.has("udp-over-stream", "udp_over_stream") {
		obj["udp_over_stream"] = q.getBool("udp-over-stream", "udp_over_stream")
	}
	return nil
}

// hysteria2Params maps port hopping, obfuscation and bandwidth hints.
func (q *uriQuery) hysteria2Params(obj map[string]any) error {
	obfs := strings.ToLower(q.get("obfs"))
	secret := q.get("obfs-password", "obfsPassword")
	switch obfs {
	case "salamander", "gecko":
		obj["obfs"] = map[string]any{"type": obfs, "password": secret}
	case "", "none":
		if secret != "" {
			return errors.New("Hysteria2 obfs password requires an obfs type")
		}
	default:
		return fmt.Errorf("unsupported Hysteria2 obfs type %q", obfs)
	}
	if ports := q.get("ports", "mport"); ports != "" {
		ranges, err := portRangeList(ports)
		if err != nil {
			return errors.New("invalid Hysteria2 port hopping ranges")
		}
		for i, entry := range ranges {
			if value, ok := entry.(string); ok && !strings.Contains(value, ":") {
				// The kernel expands server_ports entries as ranges only, so
				// a lone port needs the degenerate "n:n" spelling.
				ranges[i] = value + ":" + value
			}
		}
		obj["server_ports"] = ranges
	}
	if interval := q.get("hop-interval", "hopInterval"); interval != "" {
		seconds, err := strconv.Atoi(interval)
		if err != nil || seconds <= 0 {
			return errors.New("invalid Hysteria2 hop interval")
		}
		obj["hop_interval"] = strconv.Itoa(seconds) + "s"
	}
	if up := q.get("up"); up != "" {
		bandwidth, err := parseBandwidth(up)
		if err != nil {
			return err
		}
		obj["up_mbps"] = bandwidth
	}
	if down := q.get("down"); down != "" {
		bandwidth, err := parseBandwidth(down)
		if err != nil {
			return err
		}
		obj["down_mbps"] = bandwidth
	}
	return nil
}

// wireguardURI imports wireguard:// links, which carry the local private key
// as the userinfo and describe exactly one peer using the endpoint schema.
func wireguardURI(u *url.URL, q *uriQuery, port int) (domain.NodeSpec, error) {
	privateKey := u.User.Username()
	if _, present := u.User.Password(); present || strings.Contains(privateKey, ":") {
		return domain.NodeSpec{}, errors.New("invalid WireGuard private key")
	}
	publicKey := q.get("public-key", "publicKey")
	if publicKey == "" {
		return domain.NodeSpec{}, errors.New("wireguard URI is missing the peer public key")
	}
	peer := map[string]any{"public_key": publicKey, "address": u.Hostname(), "port": port}
	if secret := q.get("pre-shared-key", "presharedkey"); secret != "" {
		peer["pre_shared_key"] = secret
	}
	if allowed := q.get("allowed-ips", "allowedIPs"); allowed != "" {
		peer["allowed_ips"] = appendPrefixes(nil, allowed)
	} else {
		peer["allowed_ips"] = []any{"0.0.0.0/0", "::/0"}
	}
	if reserved := q.get("reserved"); reserved != "" {
		if values := reservedValues(reserved); len(values) > 0 {
			peer["reserved"] = values
		}
	}
	var address []any
	address = appendPrefixes(address, q.get("ip"))
	address = appendPrefixes(address, q.get("ipv6"))
	obj := map[string]any{"type": "wireguard", "private_key": privateKey, "address": address, "peers": []any{peer}}
	if mtu := q.get("mtu"); mtu != "" {
		if value, err := strconv.Atoi(mtu); err == nil && value > 0 {
			obj["mtu"] = value
		}
	}
	q.get("dns") // consumed and dropped: tunnel resolution has no endpoint field
	name := cmp.Or(u.Fragment, "wireguard-"+net.JoinHostPort(u.Hostname(), strconv.Itoa(port)))
	return makeNode(name, obj)
}

// proxyURIDefaultPorts lists the ports assumed when a plain proxy share link
// omits one.
var proxyURIDefaultPorts = map[string]int{"http": 80, "https": 443, "socks5": 1080, "socks5h": 1080, "socks": 1080}

// proxyURI imports plain proxy share links: http(s)://user:pass@host:port and
// socks5://user:pass@host:port. Unlike proxy-protocol URIs these carry no TLS
// or transport extension beyond optional HTTPS settings.
func proxyURI(u *url.URL) (domain.NodeSpec, error) {
	if u.Path != "" && u.Path != "/" {
		return domain.NodeSpec{}, errors.New("unexpected URI path")
	}
	port := proxyURIDefaultPorts[u.Scheme]
	if u.Port() != "" {
		value, ok := parsePort(u.Port())
		if !ok {
			return domain.NodeSpec{}, errors.New("invalid server port")
		}
		port = value
	}
	q, _ := url.ParseQuery(u.RawQuery)
	obj := map[string]any{"server": u.Hostname(), "server_port": port}
	switch u.Scheme {
	case "socks5", "socks5h", "socks":
		obj["type"], obj["version"] = "socks", "5"
	default:
		obj["type"] = "http"
	}
	if u.User != nil {
		username := u.User.Username()
		if password, present := u.User.Password(); present {
			obj["username"], obj["password"] = username, password
		} else if decoded, err := base64.StdEncoding.DecodeString(username); err == nil {
			// Some clients embed the plain user:pass pair base64 encoded;
			// adopt a decoding only when it really holds both halves, since
			// ordinary usernames can be valid base64 by accident.
			if user, pass, found := strings.Cut(string(decoded), ":"); found {
				obj["username"], obj["password"] = user, pass
			} else {
				obj["username"] = username
			}
		} else {
			obj["username"] = username
		}
	}
	if u.Scheme == "https" {
		tls, err := uriTLS(q, "tls")
		if err != nil {
			return domain.NodeSpec{}, err
		}
		obj["tls"] = tls
	}
	return makeNode(cmp.Or(u.Fragment, q.Get("remarks"), q.Get("name")), obj)
}

func ssURI(raw string) (domain.NodeSpec, error) {
	rest := strings.TrimPrefix(raw, "ss://")
	name := ""
	if i := strings.IndexByte(rest, '#'); i >= 0 {
		var err error
		name, err = url.PathUnescape(rest[i+1:])
		if err != nil {
			return domain.NodeSpec{}, errors.New("invalid node name encoding")
		}
		rest = rest[:i]
	}
	query := ""
	if i := strings.IndexByte(rest, '?'); i >= 0 {
		query = rest[i+1:]
		rest = rest[:i]
	}
	q, _ := url.ParseQuery(query)
	if !strings.Contains(rest, "@") {
		decoded, err := decode64(strings.TrimSuffix(rest, "/"))
		if err != nil {
			return domain.NodeSpec{}, errors.New("invalid Shadowsocks base64")
		}
		rest = string(decoded)
	}
	i := strings.LastIndexByte(rest, '@')
	if i < 1 {
		return domain.NodeSpec{}, errors.New("invalid Shadowsocks credentials")
	}
	credentials, address := rest[:i], strings.TrimSuffix(rest[i+1:], "/")
	credentials, err := url.PathUnescape(credentials)
	if err != nil {
		return domain.NodeSpec{}, errors.New("invalid Shadowsocks credential encoding")
	}
	if !strings.Contains(credentials, ":") {
		decoded, err := decode64(credentials)
		if err != nil {
			return domain.NodeSpec{}, errors.New("invalid Shadowsocks credentials")
		}
		credentials = string(decoded)
	}
	method, password, ok := strings.Cut(credentials, ":")
	if !ok {
		return domain.NodeSpec{}, errors.New("missing Shadowsocks password")
	}
	host, portText, err := net.SplitHostPort(address)
	if err != nil {
		return domain.NodeSpec{}, errors.New("invalid Shadowsocks server address")
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		return domain.NodeSpec{}, errors.New("invalid server port")
	}
	obj := map[string]any{"type": "shadowsocks", "server": host, "server_port": port, "method": method, "password": password}
	if plugin := q.Get("plugin"); plugin != "" {
		pluginName, options, _ := strings.Cut(plugin, ";")
		obj["plugin"], obj["plugin_opts"] = pluginName, options
	}
	for _, key := range []string{"udp-over-tcp", "uot"} {
		for queryKey, values := range q {
			if len(values) == 0 || !strings.EqualFold(queryKey, key) {
				continue
			}
			if enabled, ok := parseURIFlag(values[0]); ok && enabled {
				obj["udp_over_tcp"] = true
			}
		}
	}
	return makeNode(name, obj)
}

// vmessURI dispatches between the classic base64 JSON payload and the AEAD
// URL form; the JSON form wins when the payload decodes and parses as JSON.
func vmessURI(raw string) (domain.NodeSpec, []string, error) {
	payload := strings.TrimPrefix(raw, "vmess://")
	if decoded, err := decode64(payload); err == nil {
		var v map[string]any
		if json.Unmarshal(decoded, &v) == nil {
			return vmessJSON(v)
		}
	}
	return vmessLinkURI(payload)
}

// vmessJSON imports the classic base64 VMess payload.
func vmessJSON(v map[string]any) (domain.NodeSpec, []string, error) {
	port, err := number(v["port"])
	if err != nil {
		return domain.NodeSpec{}, nil, errors.New("invalid server port")
	}
	obj := map[string]any{"type": "vmess", "server": text(v["add"]), "server_port": port, "uuid": text(v["id"]), "security": cmp.Or(text(v["scy"]), "auto")}
	if text(v["aid"]) != "" {
		aid, err := number(v["aid"])
		if err != nil {
			return domain.NodeSpec{}, nil, errors.New("invalid VMess alter ID")
		}
		obj["alter_id"] = aid
	}
	if encoding := text(v["packetEncoding"]); encoding != "" {
		obj["packet_encoding"] = encoding
	}
	q := url.Values{}
	for _, key := range []string{"sni", "alpn", "fp", "allowInsecure", "host", "path"} {
		if value := text(v[key]); value != "" {
			q.Set(key, value)
		}
	}
	network := strings.ToLower(cmp.Or(text(v["net"]), "tcp"))
	q.Set("type", network)
	if header := text(v["type"]); header != "" && !strings.EqualFold(header, "none") {
		q.Set("headerType", header)
	}
	if network == "grpc" {
		q.Set("serviceName", text(v["path"]))
		q.Del("path")
	}
	tlsFlag := strings.ToLower(text(v["tls"]))
	switch tlsFlag {
	case "tls", "true", "1":
		tlsFlag = "tls"
	case "", "none", "0", "false":
		tlsFlag = "none"
	}
	tls, err := uriTLS(q, tlsFlag)
	if err != nil {
		return domain.NodeSpec{}, nil, err
	}
	if tls != nil {
		obj["tls"] = tls
	}
	transport, err := uriTransport(q)
	if err != nil {
		return domain.NodeSpec{}, nil, err
	}
	if transport != nil {
		obj["transport"] = transport
	}
	spec, err := makeNode(text(v["ps"]), obj)
	if err != nil {
		return domain.NodeSpec{}, nil, err
	}
	return spec, nil, nil
}

// vmessLinkURI imports the AEAD URL form, vmess://uuid@host:port?params,
// whose TLS and transport parameters map like a VLESS link.
func vmessLinkURI(payload string) (domain.NodeSpec, []string, error) {
	u, err := url.Parse("vmess://" + payload)
	if err != nil {
		return domain.NodeSpec{}, nil, errors.New("invalid VMess URI")
	}
	if u.Path != "" && u.Path != "/" {
		return domain.NodeSpec{}, nil, errors.New("unexpected URI path")
	}
	if u.User == nil {
		return domain.NodeSpec{}, nil, errors.New("missing node credentials")
	}
	if _, present := u.User.Password(); present {
		return domain.NodeSpec{}, nil, errors.New("invalid VMess URI credentials")
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil {
		return domain.NodeSpec{}, nil, errors.New("invalid server port")
	}
	tracker := newURIQuery(u.RawQuery)
	obj := map[string]any{"type": "vmess", "server": u.Hostname(), "server_port": port, "uuid": u.User.Username()}
	if err := tracker.vlessParams(obj, false); err != nil {
		return domain.NodeSpec{}, nil, err
	}
	if strings.EqualFold(tracker.get("encryption"), "none") {
		// Encryption none is a real VMess wire setting, unlike the other
		// spellings which only name the default cipher selection.
		obj["security"] = "none"
	}
	security, err := tracker.resolveSecurity("none")
	if err != nil {
		return domain.NodeSpec{}, nil, err
	}
	tls, err := uriTLS(tracker.values, security)
	if err != nil {
		return domain.NodeSpec{}, nil, err
	}
	if tls != nil {
		obj["tls"] = tls
	}
	transport, err := uriTransport(tracker.values)
	if err != nil {
		return domain.NodeSpec{}, nil, err
	}
	if transport != nil {
		obj["transport"] = transport
	}
	spec, err := makeNode(cmp.Or(u.Fragment, tracker.get("remarks"), tracker.get("name")), obj)
	if err != nil {
		return domain.NodeSpec{}, nil, err
	}
	return spec, tracker.unconsumed(), nil
}

// takeQuery returns the first value among the given names and deletes every
// matching entry. Inside uriTLS and uriTransport a deletion marks the key as
// consumed, because those helpers receive the tracker's value map directly.
func takeQuery(q url.Values, names ...string) string {
	value := ""
	for _, name := range names {
		for queryKey, values := range q {
			if len(values) == 0 || !strings.EqualFold(queryKey, name) {
				continue
			}
			if value == "" {
				value = values[0]
			}
			delete(q, queryKey)
		}
	}
	return value
}

// parseURIFlag parses a boolean query value: the strconv.ParseBool spellings
// plus yes/on. The second result reports whether the value was a flag at all.
func parseURIFlag(value string) (bool, bool) {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "1", "t", "true", "yes", "on":
		return true, true
	case "0", "f", "false", "no", "off":
		return false, true
	}
	return false, false
}

// parseBandwidth reads a Hysteria2 bandwidth hint: a plain Mbps integer or a
// "10 Mbps" style value.
func parseBandwidth(value string) (int, error) {
	value = strings.TrimSuffix(strings.ToLower(strings.Join(strings.Fields(value), "")), "mbps")
	bandwidth, err := strconv.Atoi(value)
	if err != nil || bandwidth < 0 {
		return 0, errors.New("invalid Hysteria2 bandwidth")
	}
	return bandwidth, nil
}

// splitList splits a comma-separated parameter, trimming whitespace and
// dropping empty entries.
func splitList(value string) []any {
	var list []any
	for _, entry := range strings.Split(value, ",") {
		if entry = strings.TrimSpace(entry); entry != "" {
			list = append(list, entry)
		}
	}
	return list
}

// uriTLS maps the shared TLS parameters onto sing-box outbound TLS options.
// security arrives pre-normalized ("none", "tls" or "reality"). Every key this
// function examines is deleted from q so unconsumed-key tracking stays
// accurate; see the uriQuery tracker.
func uriTLS(q url.Values, security string) (map[string]any, error) {
	takeQuery(q, "security")
	name := takeQuery(q, "sni", "servername", "peer")
	alpn := takeQuery(q, "alpn")
	insecure := takeQuery(q, "allowInsecure", "allow-insecure", "insecure", "skip-cert-verify")
	fingerprint := takeQuery(q, "fp", "fingerprint", "client-fingerprint")
	publicKey := takeQuery(q, "pbk", "publicKey", "public-key")
	shortID := takeQuery(q, "sid", "shortId", "short-id")
	// SpiderX has no kernel field; consume and drop it rather than failing the
	// whole node over a value nothing can use.
	takeQuery(q, "spx", "spiderX", "spider-x")
	if security == "none" || security == "" {
		return nil, nil
	}
	if security != "tls" && security != "reality" {
		return nil, errors.New("unsupported URI TLS security mode")
	}
	tls := map[string]any{"enabled": true}
	if name != "" {
		// "off" asks for a ClientHello without SNI rather than naming a host.
		if strings.EqualFold(name, "off") {
			tls["disable_sni"] = true
		} else {
			tls["server_name"] = name
		}
	}
	if insecure != "" {
		enabled, ok := parseURIFlag(insecure)
		if !ok {
			return nil, errors.New("invalid insecure TLS option")
		}
		tls["insecure"] = enabled
	}
	if entries := splitList(alpn); len(entries) > 0 {
		tls["alpn"] = entries
	}
	if fingerprint != "" {
		tls["utls"] = map[string]any{"enabled": true, "fingerprint": fingerprint}
	}
	if security == "reality" {
		if publicKey == "" {
			return nil, errors.New("reality parameters require pbk")
		}
		tls["reality"] = map[string]any{"enabled": true, "public_key": publicKey, "short_id": shortID}
		if tls["utls"] == nil {
			tls["utls"] = map[string]any{"enabled": true, "fingerprint": "chrome"}
		}
	}
	return tls, nil
}

// uriTransport maps the transport parameters. As in uriTLS, examined keys are
// deleted from q so they do not resurface as unconsumed.
func uriTransport(q url.Values) (map[string]any, error) {
	network := strings.ToLower(cmp.Or(takeQuery(q, "type"), takeQuery(q, "network"), "tcp"))
	headerType := strings.ToLower(takeQuery(q, "headerType"))
	switch {
	case headerType == "" || headerType == "none":
	case network == "tcp" && headerType == "http":
		return httpTransport(takeQuery(q, "host"), takeQuery(q, "path")), nil
	case network == "grpc" && headerType == "gun":
		// gun is the only gRPC mode sing-box speaks; the marker is redundant.
	default:
		return nil, fmt.Errorf("TCP header obfuscation %q cannot be translated", headerType)
	}
	switch network {
	case "tcp", "none":
		return nil, nil
	case "ws":
		return wsTransport(q)
	case "grpc":
		if mode := strings.ToLower(takeQuery(q, "mode")); mode != "" && mode != "gun" {
			return nil, fmt.Errorf("grpc mode %q is not supported", mode)
		}
		transport := map[string]any{"type": "grpc"}
		if name := cmp.Or(takeQuery(q, "serviceName"), takeQuery(q, "service-name"), takeQuery(q, "path")); name != "" {
			transport["service_name"] = name
		}
		return transport, nil
	case "httpupgrade":
		transport := map[string]any{"type": "httpupgrade"}
		path, _, _ := stripEarlyData(cmp.Or(takeQuery(q, "path"), "/"))
		// An early-data hint on an HTTP upgrade path cannot map anywhere;
		// strip it like the Surge parser does instead of failing the node.
		transport["path"] = path
		if host := takeQuery(q, "host"); host != "" {
			transport["host"] = host
		}
		return transport, nil
	case "h2", "http":
		return httpTransport(takeQuery(q, "host"), takeQuery(q, "path")), nil
	default:
		return nil, fmt.Errorf("unsupported URI transport %q", network)
	}
}

func wsTransport(q url.Values) (map[string]any, error) {
	transport := map[string]any{"type": "ws"}
	maxEarlyData := 0
	if path := takeQuery(q, "path"); path != "" {
		cleaned, size, err := stripEarlyData(path)
		if err != nil {
			return nil, err
		}
		if cleaned != "" {
			transport["path"] = cleaned
		}
		maxEarlyData = size
	}
	// The path hint wins over the query parameter; the header name merges.
	if earlyData := takeQuery(q, "ed"); earlyData != "" && maxEarlyData == 0 {
		size, err := strconv.Atoi(earlyData)
		if err != nil || size < 0 {
			return nil, errors.New("invalid WebSocket early data size")
		}
		maxEarlyData = size
	}
	headerName := takeQuery(q, "eh")
	if maxEarlyData > 0 {
		transport["max_early_data"] = maxEarlyData
		transport["early_data_header_name"] = cmp.Or(headerName, "Sec-WebSocket-Protocol")
	}
	if host := takeQuery(q, "host"); host != "" {
		transport["headers"] = map[string]string{"Host": host}
	}
	return transport, nil
}

// httpTransport maps the h2/http family onto the kernel's HTTP transport,
// whose host list is what the comma-separated host parameter holds.
func httpTransport(host, path string) map[string]any {
	transport := map[string]any{"type": "http"}
	if hosts := splitList(host); len(hosts) > 0 {
		transport["host"] = hosts
	}
	transport["path"] = cmp.Or(strings.TrimSpace(path), "/")
	return transport
}

// stripEarlyData removes the WebSocket-style "?ed=n" early-data hint from a
// transport path and returns the cleaned path plus the hint size.
func stripEarlyData(path string) (string, int, error) {
	parsed, err := url.Parse(path)
	if err != nil {
		return path, 0, errors.New("invalid transport path")
	}
	query, err := url.ParseQuery(parsed.RawQuery)
	if err != nil {
		return path, 0, errors.New("invalid transport path parameters")
	}
	encoded := query.Get("ed")
	if encoded == "" {
		return path, 0, nil
	}
	size, err := strconv.Atoi(encoded)
	if err != nil || size < 0 {
		return path, 0, errors.New("invalid WebSocket early data size")
	}
	query.Del("ed")
	parsed.RawQuery = query.Encode()
	return parsed.String(), size, nil
}
