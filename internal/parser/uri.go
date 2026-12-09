package parser

import (
	"cmp"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
)

// parseURI parses one share link. The second return value lists the query
// parameters the node did not consume, so the document layer can warn about
// provider extensions this translator does not understand; see uriQuery.
func parseURI(raw string) (NodeSpec, []string, error) {
	switch {
	case strings.HasPrefix(raw, "ss://"):
		spec, err := ssURI(raw)
		return spec, nil, err
	case strings.HasPrefix(raw, "vmess://"):
		return vmessURI(raw)
	}
	u, err := url.Parse(raw)
	if err != nil {
		return NodeSpec{}, nil, errors.New("invalid node URI")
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
		return NodeSpec{}, nil, fmt.Errorf("unsupported URI protocol %q", u.Scheme)
	}
	if u.Path != "" && u.Path != "/" {
		return NodeSpec{}, nil, errors.New("unexpected URI path")
	}
	port := 443
	if u.Port() != "" {
		port, err = strconv.Atoi(u.Port())
		if err != nil {
			return NodeSpec{}, nil, errors.New("invalid server port")
		}
	}
	if u.User == nil {
		return NodeSpec{}, nil, errors.New("missing node credentials")
	}
	tracker := newURIQuery(u.RawQuery)
	if typ == "wireguard" {
		spec, err := wireguardURI(u, tracker, port)
		if err != nil {
			return NodeSpec{}, nil, err
		}
		return spec, tracker.unconsumed(), nil
	}
	obj := map[string]any{"type": typ, "server": u.Hostname(), "server_port": port}
	switch typ {
	case "vless":
		if _, present := u.User.Password(); present {
			return NodeSpec{}, nil, errors.New("invalid VLESS URI credentials")
		}
		obj["uuid"] = u.User.Username()
		if err := tracker.vlessParams(obj, true); err != nil {
			return NodeSpec{}, nil, err
		}
	case "tuic":
		obj["uuid"] = u.User.Username()
		if password, present := u.User.Password(); present {
			obj["password"] = password
		}
		if err := tracker.tuicParams(obj); err != nil {
			return NodeSpec{}, nil, err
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
			return NodeSpec{}, nil, err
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
		return NodeSpec{}, nil, errors.New("certificate pinning URI parameter cannot be translated")
	}
	defaultSecurity := "tls"
	if typ == "vless" {
		defaultSecurity = "none"
	}
	security, err := tracker.resolveSecurity(defaultSecurity)
	if err != nil {
		return NodeSpec{}, nil, err
	}
	if typ == "tuic" && security == "none" {
		// TUIC rides QUIC, so its links cannot opt out of TLS.
		security = "tls"
	}
	tls, err := uriTLS(tracker.values, security)
	if err != nil {
		return NodeSpec{}, nil, err
	}
	if tls != nil {
		if typ == "tuic" && tracker.has("disable-sni", "disable_sni") {
			tls["disable_sni"] = tracker.getBool("disable-sni", "disable_sni")
		}
		obj["tls"] = tls
	}
	transport, err := uriTransport(tracker.values)
	if err != nil {
		return NodeSpec{}, nil, err
	}
	if transport != nil {
		obj["transport"] = transport
	}
	spec, err := makeNode(cmp.Or(u.Fragment, tracker.get("remarks"), tracker.get("name")), obj)
	if err != nil {
		return NodeSpec{}, nil, err
	}
	return spec, tracker.unconsumed(), nil
}
