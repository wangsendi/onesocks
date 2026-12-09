// Package parser converts subscription documents into independent sing-box outbounds.
package parser

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net"
	"slices"
	"strconv"
	"strings"

	"onesocks/internal/domain"

	"github.com/sagernet/sing-box/transport/sip003"
)

var supported = map[string]bool{"shadowsocks": true, "vless": true, "trojan": true, "vmess": true, "hysteria2": true, "hysteria": true, "tuic": true, "snell": true, "anytls": true, "http": true, "socks": true, "wireguard": true}

// Parse accepts URI lists (proxy protocols plus http/https/socks5 links),
// provider proxy lists (host:port:user:pass), sing-box/V2Ray JSON, Clash YAML
// and Surge profiles, optionally base64 encoded.
// Diagnostics deliberately never include URI credentials or source documents.
func Parse(data []byte) (domain.ParseResult, error) {
	var result domain.ParseResult
	data = bytes.TrimSpace(bytes.TrimPrefix(data, []byte{0xef, 0xbb, 0xbf}))
	if len(data) == 0 {
		return result, errors.New("subscription is empty")
	}
	if decoded, err := decode64(string(data)); err == nil {
		decoded = bytes.TrimSpace(bytes.TrimPrefix(bytes.TrimSpace(decoded), []byte{0xef, 0xbb, 0xbf}))
		// Only commit the decode when the payload re-detects as a supported
		// format; otherwise a stray base64-looking document would silently
		// replace the input and decode into garbage entries.
		if len(decoded) > 0 && looksLikeSubscription(decoded) {
			data = decoded
		}
	}
	if json.Valid(data) && (data[0] == '{' || data[0] == '[') {
		return parseJSON(data)
	}
	lines := splitLines(data)
	firstLine := firstSignificantLine(lines)
	ignored := map[string]int{}
	var docResult domain.ParseResult
	var docErr error
	fallback := false
	// Documents that open with something other than a link stay in the
	// single-format dispatch — but when that format yields no nodes, a mixed
	// document may still hold URI or proxy-list lines, so parsing falls back
	// to the per-line loop below instead of failing outright.
	if firstLine != "" && !hasURIScheme(firstLine) {
		docResult, docErr = dispatchDocument(data, lines, firstLine)
		if len(docResult.Nodes) > 0 {
			return docResult, nil
		}
		fallback = true
	}
	for i, line := range lines {
		raw := line
		line = strings.TrimSpace(line)
		if line == "" || isComment(line) {
			continue
		}
		// A failed document parse means this is probably a config file, not
		// a paste; only top-level lines are importable candidates there,
		// because YAML embeds arbitrary values (URLs included) on indented
		// lines and mistaking those for entries would misparse the file.
		if fallback && len(raw) > 0 && (raw[0] == ' ' || raw[0] == '\t') {
			continue
		}
		n, unconsumed, err := parseURI(line)
		if err != nil {
			// Mixed documents carry provider proxy lists between share links;
			// a line that fails as a URI still counts when it parses as one.
			if alt, altErr := proxyListEntry(line); altErr == nil {
				n, unconsumed, err = alt, nil, nil
			}
		}
		appendNode(&result, n, err, i)
		for _, key := range unconsumed {
			ignored[key]++
		}
	}
	if len(result.Nodes) == 0 && docErr != nil {
		return docResult, docErr
	}
	for _, key := range slices.Sorted(maps.Keys(ignored)) {
		result.Warnings = append(result.Warnings, fmt.Sprintf("ignored URI parameter %q on %d entries", key, ignored[key]))
	}
	return finish(result)
}

// firstSignificantLine returns the first non-empty, non-comment line.
func firstSignificantLine(lines []string) string {
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" || isComment(line) {
			continue
		}
		return line
	}
	return ""
}

// documentFormats routes a non-URI document by its first significant line,
// first claim wins. The order is load-bearing: the Surge detector claims
// every bracketed section header, so the WireGuard sniffer must come first
// or wgcf profiles would be misrouted. Every parser receives the raw
// document plus its normalized lines and uses whichever its format needs;
// the trailing entry claims every line and is the fallback.
var documentFormats = []struct {
	name   string
	claims func(firstLine string) bool
	parse  func(data []byte, lines []string) (domain.ParseResult, error)
}{
	{name: "wireguard", claims: isWireGuardDocument, parse: parseWireGuardDoc},
	{name: "surge", claims: isSurge, parse: parseSurge},
	{name: "proxylist", claims: looksLikeProxyList, parse: parseProxyListDoc},
	{name: "clash", claims: func(string) bool { return true }, parse: parseClash}, // fallback
}

// dispatchDocument runs the format table against a first line that starts no
// URI entry. The fallback entry claims every line, so the loop always
// matches; the tail degrades to the shared no-nodes error should the table
// ever lose that fallback.
func dispatchDocument(data []byte, lines []string, firstLine string) (domain.ParseResult, error) {
	for _, format := range documentFormats {
		if format.claims(firstLine) {
			return format.parse(data, lines)
		}
	}
	return finish(domain.ParseResult{})
}

// looksLikeSubscription reports whether a candidate payload re-detects as one
// of the supported formats. It guards the transparent base64 step above.
func looksLikeSubscription(data []byte) bool {
	if json.Valid(data) && (data[0] == '{' || data[0] == '[') {
		return true
	}
	firstLine := ""
	for _, line := range splitLines(data) {
		line = strings.TrimSpace(line)
		if line == "" || isComment(line) {
			continue
		}
		firstLine = line
		break
	}
	if hasURIScheme(firstLine) || isWireGuardDocument(firstLine) || isSurge(firstLine) || looksLikeProxyList(firstLine) {
		return true
	}
	// Clash documents may open with arbitrary top-level settings, so the
	// "proxies:" key is matched anywhere rather than on the first line.
	return clashDocument(data)
}

// clashDocument reports whether any line declares the Clash "proxies:" key;
// Clash documents may open with arbitrary top-level settings.
func clashDocument(data []byte) bool {
	for _, line := range splitLines(data) {
		if strings.HasPrefix(strings.TrimSpace(line), "proxies:") {
			return true
		}
	}
	return false
}

// splitLines normalizes CRLF and splits a document into lines.
func splitLines(data []byte) []string {
	return strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n")
}

func isComment(line string) bool {
	return strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") || strings.HasPrefix(line, "//")
}

func hasURIScheme(line string) bool {
	scheme, _, found := strings.Cut(line, "://")
	if !found || scheme == "" {
		return false
	}
	for i, c := range scheme {
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' {
			continue
		}
		if i > 0 && (c >= '0' && c <= '9' || c == '+' || c == '-' || c == '.') {
			continue
		}
		return false
	}
	return true
}

func finish(r domain.ParseResult) (domain.ParseResult, error) {
	if len(r.Nodes) == 0 {
		return r, errors.New("subscription contains no supported valid nodes")
	}
	return r, nil
}

func appendNode(r *domain.ParseResult, n domain.NodeSpec, err error, index int) {
	if err != nil {
		r.Warnings = append(r.Warnings, fmt.Sprintf("entry %d: %s", index+1, err))
		return
	}
	r.Nodes = append(r.Nodes, n)
}

func decode64(s string) ([]byte, error) {
	s = strings.Join(strings.Fields(s), "")
	for _, encoding := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if b, err := encoding.DecodeString(s); err == nil {
			return b, nil
		}
	}
	return nil, errors.New("invalid base64")
}

func makeNode(name string, obj map[string]any) (domain.NodeSpec, error) {
	var zero domain.NodeSpec
	typ := text(obj["type"])
	if !supported[typ] {
		return zero, errors.New("unsupported outbound protocol")
	}
	if typ == "wireguard" {
		if err := normalizeWireGuard(obj); err != nil {
			return zero, err
		}
	}
	if text(obj["detour"]) != "" {
		return zero, errors.New("chained outbounds cannot be imported independently")
	}
	for _, field := range []string{"server_port", "min_idle_session"} {
		if value, present := obj[field]; present && value != nil {
			count, err := number(value)
			if err != nil {
				return zero, errors.New("invalid outbound numeric field")
			}
			obj[field] = count
		}
	}
	if typ == "vmess" && text(obj["security"]) == "" {
		obj["security"] = "auto"
	}
	if err := validateNodeFields(obj); err != nil {
		return zero, err
	}
	if err := rejectLocalFiles(obj); err != nil {
		return zero, err
	}
	if strings.TrimSpace(name) == "" {
		name = typ + "-" + net.JoinHostPort(text(obj["server"]), text(obj["server_port"]))
	}
	encoded, err := json.Marshal(obj)
	if err != nil {
		return zero, errors.New("invalid outbound configuration")
	}
	return domain.NodeSpec{Name: name, Outbound: encoded}, nil
}

// A downloaded node may contain inline TLS material, but cannot direct the
// application to load local certificate/key files. Other validation belongs
// to sing-box's actual options decoder and protocol constructors.
func rejectLocalFiles(obj map[string]any) error {
	if tls, ok := obj["tls"].(map[string]any); ok {
		for _, field := range []string{"certificate_path", "client_certificate_path", "client_key_path"} {
			if tls[field] != nil {
				return errors.New("subscription TLS cannot reference local files")
			}
		}
		if ech, ok := tls["ech"].(map[string]any); ok && ech["config_path"] != nil {
			return errors.New("subscription ECH cannot reference local files")
		}
	}
	if obj["plugin"] == "v2ray-plugin" {
		options, err := sip003.ParsePluginOptions(text(obj["plugin_opts"]))
		if err != nil {
			return errors.New("invalid Shadowsocks plugin options")
		}
		if _, present := options.Get("cert"); present {
			return errors.New("subscription plugin cannot reference local certificate files")
		}
	}
	return nil
}

// requiredNodeFields names the fields every protocol needs for a handshake to
// even be attempted. Nodes missing them get an import-time warning instead of
// failing later at sing-box decode or, worse, at connect time.
var requiredNodeFields = map[string][]string{
	"shadowsocks": {"server", "method", "password"},
	"vmess":       {"server", "uuid"},
	"vless":       {"server", "uuid"},
	"trojan":      {"server", "password"},
	"hysteria2":   {"server", "password"},
	"anytls":      {"server", "password"},
	"tuic":        {"server", "uuid", "password"},
	"snell":       {"server", "psk"},
	"wireguard":   {"private_key", "peers"},
}

// validateNodeFields rejects outbounds whose protocol-mandatory fields are
// empty. Strings must be non-empty; lists must be non-nil and non-empty.
func validateNodeFields(obj map[string]any) error {
	for _, field := range requiredNodeFields[text(obj["type"])] {
		if emptyNodeField(obj[field]) {
			return fmt.Errorf("outbound is missing required %s", field)
		}
	}
	// hysteria clients authenticate either with auth_str or a users entry.
	if text(obj["type"]) == "hysteria" && emptyNodeField(obj["auth_str"]) && emptyNodeField(obj["users"]) {
		return errors.New("outbound is missing required auth_str")
	}
	return nil
}

func emptyNodeField(value any) bool {
	switch t := value.(type) {
	case string:
		return strings.TrimSpace(t) == ""
	case []any:
		return len(t) == 0
	case nil:
		return true
	default:
		return false
	}
}

// portRangeList converts provider port ranges ("20000-40000,50000" or
// semicolon separated) into sing-box server_ports entries. The kernel's port
// parser only accepts ranges, so a single port widens to "n:n".
func portRangeList(ranges string) ([]any, error) {
	var list []any
	for _, piece := range strings.FieldsFunc(ranges, func(r rune) bool { return r == ',' || r == ';' }) {
		port, ok := parsePort(strings.TrimSpace(piece))
		if ok {
			list = append(list, strconv.Itoa(port)+":"+strconv.Itoa(port))
			continue
		}
		from, to, found := strings.Cut(strings.TrimSpace(piece), "-")
		fromPort, okFrom := parsePort(strings.TrimSpace(from))
		toPort, okTo := parsePort(strings.TrimSpace(to))
		if !found || !okFrom || !okTo || fromPort >= toPort {
			return nil, fmt.Errorf("invalid port range %q", piece)
		}
		list = append(list, strconv.Itoa(fromPort)+":"+strconv.Itoa(toPort))
	}
	if len(list) == 0 {
		return nil, errors.New("empty port range")
	}
	return list, nil
}

func text(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case float64:
		return strconv.FormatFloat(t, 'f', -1, 64)
	case int:
		return strconv.Itoa(t)
	case int64:
		return strconv.FormatInt(t, 10)
	case bool:
		return strconv.FormatBool(t)
	default:
		return ""
	}
}
func number(v any) (int, error) { return strconv.Atoi(text(v)) }
