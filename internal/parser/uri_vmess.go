package parser

import (
	"cmp"
	"encoding/json"
	"errors"
	"net/url"
	"strconv"
	"strings"
)

// vmessURI dispatches between the classic base64 JSON payload and the AEAD
// URL form; the JSON form wins when the payload decodes and parses as JSON.
func vmessURI(raw string) (NodeSpec, []string, error) {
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
func vmessJSON(v map[string]any) (NodeSpec, []string, error) {
	port, err := number(v["port"])
	if err != nil {
		return NodeSpec{}, nil, errors.New("invalid server port")
	}
	obj := map[string]any{"type": "vmess", "server": text(v["add"]), "server_port": port, "uuid": text(v["id"]), "security": cmp.Or(text(v["scy"]), "auto")}
	if text(v["aid"]) != "" {
		aid, err := number(v["aid"])
		if err != nil {
			return NodeSpec{}, nil, errors.New("invalid VMess alter ID")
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
		return NodeSpec{}, nil, err
	}
	if tls != nil {
		obj["tls"] = tls
	}
	transport, err := uriTransport(q)
	if err != nil {
		return NodeSpec{}, nil, err
	}
	if transport != nil {
		obj["transport"] = transport
	}
	spec, err := makeNode(text(v["ps"]), obj)
	if err != nil {
		return NodeSpec{}, nil, err
	}
	return spec, nil, nil
}

// vmessLinkURI imports the AEAD URL form, vmess://uuid@host:port?params,
// whose TLS and transport parameters map like a VLESS link.
func vmessLinkURI(payload string) (NodeSpec, []string, error) {
	u, err := url.Parse("vmess://" + payload)
	if err != nil {
		return NodeSpec{}, nil, errors.New("invalid VMess URI")
	}
	if u.Path != "" && u.Path != "/" {
		return NodeSpec{}, nil, errors.New("unexpected URI path")
	}
	if u.User == nil {
		return NodeSpec{}, nil, errors.New("missing node credentials")
	}
	if _, present := u.User.Password(); present {
		return NodeSpec{}, nil, errors.New("invalid VMess URI credentials")
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil {
		return NodeSpec{}, nil, errors.New("invalid server port")
	}
	tracker := newURIQuery(u.RawQuery)
	obj := map[string]any{"type": "vmess", "server": u.Hostname(), "server_port": port, "uuid": u.User.Username()}
	if err := tracker.vlessParams(obj, false); err != nil {
		return NodeSpec{}, nil, err
	}
	if strings.EqualFold(tracker.get("encryption"), "none") {
		// Encryption none is a real VMess wire setting, unlike the other
		// spellings which only name the default cipher selection.
		obj["security"] = "none"
	}
	security, err := tracker.resolveSecurity("none")
	if err != nil {
		return NodeSpec{}, nil, err
	}
	tls, err := uriTLS(tracker.values, security)
	if err != nil {
		return NodeSpec{}, nil, err
	}
	if tls != nil {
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
