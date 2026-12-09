package parser

import (
	"cmp"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"strings"
)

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
