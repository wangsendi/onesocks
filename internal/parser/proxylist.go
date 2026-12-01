package parser

import (
	"errors"
	"net"
	"strconv"
	"strings"

	"onesocks/internal/domain"
)

// Provider panels commonly export proxy pools as host:port:user:pass lines.
// These entries are imported as HTTP CONNECT proxies; SOCKS5 pools should be
// distributed as socks5:// URI lists and are accepted in the same document.
func looksLikeProxyList(line string) bool {
	host, port, _, ok := splitProxyEntry(line)
	return ok && validListHost(host) && validListPort(port)
}

func parseProxyList(data []byte) (domain.ParseResult, error) {
	var result domain.ParseResult
	lines := strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n")
	for i, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") || strings.HasPrefix(line, "//") {
			continue
		}
		if hasURIScheme(line) {
			n, err := parseURI(line)
			appendNode(&result, n, err, i)
			continue
		}
		n, err := proxyListEntry(line)
		appendNode(&result, n, err, i)
	}
	return finish(result)
}

func proxyListEntry(line string) (domain.NodeSpec, error) {
	host, portText, credentials, ok := splitProxyEntry(line)
	if !ok {
		return domain.NodeSpec{}, errors.New("expected host:port:user:pass")
	}
	if !validListHost(host) {
		return domain.NodeSpec{}, errors.New("invalid server address")
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 {
		return domain.NodeSpec{}, errors.New("invalid server port")
	}
	obj := map[string]any{"type": "http", "server": host, "server_port": port}
	if credentials != "" {
		if username, password, found := strings.Cut(credentials, ":"); found {
			obj["username"], obj["password"] = username, password
		} else {
			obj["username"] = credentials
		}
	}
	return makeNode("", obj)
}

// splitProxyEntry splits host:port[:user[:pass]...]. Bracketed IPv6 hosts and
// passwords containing colons are preserved; everything after the port field
// belongs to the credentials.
func splitProxyEntry(line string) (host, port, credentials string, ok bool) {
	if strings.HasPrefix(line, "[") {
		end := strings.IndexByte(line, ']')
		if end < 0 || !strings.HasPrefix(line[end+1:], ":") {
			return "", "", "", false
		}
		host, line = line[1:end], line[end+2:]
	} else {
		var found bool
		host, line, found = strings.Cut(line, ":")
		if !found {
			return "", "", "", false
		}
	}
	port, credentials, _ = strings.Cut(strings.TrimSpace(line), ":")
	return strings.TrimSpace(host), port, credentials, true
}

func validListPort(port string) bool {
	value, err := strconv.Atoi(port)
	return err == nil && value >= 1 && value <= 65535
}

func validListHost(host string) bool {
	if host == "" {
		return false
	}
	if strings.HasPrefix(host, "[") {
		return net.ParseIP(strings.Trim(host, "[]")) != nil
	}
	if net.ParseIP(host) != nil {
		return true
	}
	// Provider lists use IP literals or fully qualified domains. Requiring a
	// dot keeps configuration keys such as "mixed-port" out of this format.
	if !strings.Contains(host, ".") {
		return false
	}
	for _, r := range host {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == '-', r == '_':
		default:
			return false
		}
	}
	return true
}
