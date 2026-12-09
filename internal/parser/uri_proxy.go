package parser

import (
	"cmp"
	"encoding/base64"
	"errors"
	"net"
	"net/url"
	"strconv"
	"strings"
)

// proxyURIDefaultPorts lists the ports assumed when a plain proxy share link
// omits one.
var proxyURIDefaultPorts = map[string]int{"http": 80, "https": 443, "socks5": 1080, "socks5h": 1080, "socks": 1080}

// proxyURI imports plain proxy share links: http(s)://user:pass@host:port and
// socks5://user:pass@host:port. Unlike proxy-protocol URIs these carry no TLS
// or transport extension beyond optional HTTPS settings.
func proxyURI(u *url.URL) (NodeSpec, error) {
	if u.Path != "" && u.Path != "/" {
		return NodeSpec{}, errors.New("unexpected URI path")
	}
	port := proxyURIDefaultPorts[u.Scheme]
	if u.Port() != "" {
		value, ok := parsePort(u.Port())
		if !ok {
			return NodeSpec{}, errors.New("invalid server port")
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
			return NodeSpec{}, err
		}
		obj["tls"] = tls
	}
	return makeNode(cmp.Or(u.Fragment, q.Get("remarks"), q.Get("name")), obj)
}

func ssURI(raw string) (NodeSpec, error) {
	rest := strings.TrimPrefix(raw, "ss://")
	name := ""
	if i := strings.IndexByte(rest, '#'); i >= 0 {
		var err error
		name, err = url.PathUnescape(rest[i+1:])
		if err != nil {
			return NodeSpec{}, errors.New("invalid node name encoding")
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
			return NodeSpec{}, errors.New("invalid Shadowsocks base64")
		}
		rest = string(decoded)
	}
	i := strings.LastIndexByte(rest, '@')
	if i < 1 {
		return NodeSpec{}, errors.New("invalid Shadowsocks credentials")
	}
	credentials, address := rest[:i], strings.TrimSuffix(rest[i+1:], "/")
	credentials, err := url.PathUnescape(credentials)
	if err != nil {
		return NodeSpec{}, errors.New("invalid Shadowsocks credential encoding")
	}
	if !strings.Contains(credentials, ":") {
		decoded, err := decode64(credentials)
		if err != nil {
			return NodeSpec{}, errors.New("invalid Shadowsocks credentials")
		}
		credentials = string(decoded)
	}
	method, password, ok := strings.Cut(credentials, ":")
	if !ok {
		return NodeSpec{}, errors.New("missing Shadowsocks password")
	}
	host, portText, err := net.SplitHostPort(address)
	if err != nil {
		return NodeSpec{}, errors.New("invalid Shadowsocks server address")
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		return NodeSpec{}, errors.New("invalid server port")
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
