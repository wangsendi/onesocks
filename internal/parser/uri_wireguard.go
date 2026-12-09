package parser

import (
	"cmp"
	"errors"
	"net"
	"net/url"
	"strconv"
	"strings"
)

// wireguardURI imports wireguard:// links, which carry the local private key
// as the userinfo and describe exactly one peer using the endpoint schema.
func wireguardURI(u *url.URL, q *uriQuery, port int) (NodeSpec, error) {
	privateKey := u.User.Username()
	if _, present := u.User.Password(); present || strings.Contains(privateKey, ":") {
		return NodeSpec{}, errors.New("invalid WireGuard private key")
	}
	publicKey := q.get("public-key", "publicKey")
	if publicKey == "" {
		return NodeSpec{}, errors.New("wireguard URI is missing the peer public key")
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
