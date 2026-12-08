package parser

import (
	"cmp"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"

	"onesocks/internal/domain"
)

// isWireGuardDocument matches the profile header case-insensitively, the way
// splitWireGuardSections already treats later [Interface] headers.
func isWireGuardDocument(firstLine string) bool {
	return strings.EqualFold(firstLine, "[Interface]")
}

// parseWireGuardDoc imports wgcf-style WireGuard profiles ([Interface] /
// [Peer] sections) as sing-box wireguard endpoint outbounds, which is the
// schema used for Cloudflare WARP nodes. A document may contain several
// [Interface] sections for batch WARP imports; each becomes a node named
// warp-1, warp-2, … (a single section keeps the plain "warp" name). The
// extension keys "Reserved" and "ClientId" in [Interface] carry the WARP
// reserved bytes; plain WARP peers usually reject handshakes without them.
func parseWireGuardDoc(_ []byte, lines []string) (domain.ParseResult, error) {
	blocks := splitWireGuardSections(lines)
	if len(blocks) == 0 {
		return domain.ParseResult{}, errors.New("no [Interface] section found")
	}
	var result domain.ParseResult
	for i, block := range blocks {
		name := "warp"
		if len(blocks) > 1 {
			name = fmt.Sprintf("warp-%d", i+1)
		}
		profile, err := parseWireGuardProfile(block, name)
		if err != nil {
			result.Warnings = append(result.Warnings, fmt.Sprintf("wireguard profile %d: %s", i+1, err))
			continue
		}
		result.Nodes = append(result.Nodes, profile.Nodes...)
		result.Warnings = append(result.Warnings, profile.Warnings...)
	}
	return finish(result)
}

// splitWireGuardSections cuts a document into one chunk per [Interface]
// section; preamble lines before the first section are dropped.
func splitWireGuardSections(lines []string) [][]string {
	var blocks [][]string
	var current []string
	started := false
	flush := func() {
		if started {
			blocks = append(blocks, current)
		}
		current = nil
	}
	for _, line := range lines {
		if strings.EqualFold(strings.TrimSpace(line), "[Interface]") {
			flush()
			started = true
		}
		if started {
			current = append(current, line)
		}
	}
	flush()
	return blocks
}

func parseWireGuardProfile(lines []string, name string) (domain.ParseResult, error) {
	var result domain.ParseResult
	var section string
	obj := map[string]any{"type": "wireguard"}
	peer := map[string]any{}
	reserved := []any(nil)
	for i, line := range lines {
		line = strings.TrimSpace(line)
		// Full-line comments only: the ClientId extension is carried in a
		// comment, and WireGuard values never contain a leading # or ;.
		if line == "" || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "#") {
			reserved = appendWireGuardClientID(reserved, line, i, &result)
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = strings.ToLower(strings.Trim(line, "[]"))
			continue
		}
		key, value, found := strings.Cut(line, "=")
		if !found {
			result.Warnings = append(result.Warnings, wireguardWarning(i, "expected key = value"))
			continue
		}
		key, value = strings.ToLower(strings.TrimSpace(key)), strings.TrimSpace(value)
		switch section {
		case "interface":
			switch key {
			case "privatekey":
				obj["private_key"] = value
			case "address":
				obj["address"] = appendPrefixes(obj["address"], value)
			case "mtu":
				if mtu, err := strconv.Atoi(value); err == nil {
					obj["mtu"] = mtu
				}
			case "reserved":
				reserved = reservedValues(value)
			}
		case "peer":
			switch key {
			case "publickey":
				peer["public_key"] = value
			case "presharedkey":
				peer["pre_shared_key"] = value
			case "allowedips":
				peer["allowed_ips"] = appendPrefixes(peer["allowed_ips"], value)
			case "persistentkeepalive":
				if keepalive, err := strconv.Atoi(value); err == nil && keepalive > 0 {
					peer["persistent_keepalive_interval"] = keepalive
				}
			case "endpoint":
				host, portText, err := net.SplitHostPort(value)
				if err != nil {
					result.Warnings = append(result.Warnings, wireguardWarning(i, "invalid peer endpoint"))
					continue
				}
				port, ok := parsePort(portText)
				if !ok {
					result.Warnings = append(result.Warnings, wireguardWarning(i, "invalid server port"))
					continue
				}
				peer["address"], peer["port"] = host, port
			}
		}
	}
	if len(reserved) > 0 {
		peer["reserved"] = reserved
	}
	if peer["public_key"] != nil {
		// The kernel rejects peers without allowed_ips; wgcf profiles always
		// declare the catch-all pair, so only hand-written profiles hit this.
		if prefixList(peer["allowed_ips"]) == nil {
			peer["allowed_ips"] = []any{"0.0.0.0/0", "::/0"}
		}
		obj["peers"] = []any{peer}
	}
	if missing := wireGuardMissing(obj, peer); len(missing) > 0 {
		return result, errors.New("wireguard profile is missing " + strings.Join(missing, ", "))
	}
	node, err := makeNode(name, obj)
	if err != nil {
		return result, err
	}
	result.Nodes = append(result.Nodes, node)
	if reserved == nil {
		result.Warnings = append(result.Warnings, "no Reserved or ClientId found in profile; Cloudflare WARP peers usually reject handshakes without reserved bytes")
	}
	return finish(result)
}

// appendWireGuardClientID decodes the "# client_id: <base64>" comment whose
// last three bytes are the WARP reserved field.
func appendWireGuardClientID(reserved []any, line string, index int, result *domain.ParseResult) []any {
	const marker = "client_id:"
	comment := strings.TrimSpace(strings.TrimPrefix(line, "#"))
	if len(comment) <= len(marker) || !strings.EqualFold(comment[:len(marker)], marker) {
		return reserved
	}
	// Slice the payload out of the original comment: lowercasing for the
	// prefix comparison would corrupt the base64 payload's case.
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(comment[len(marker):]))
	if err != nil || len(decoded) < 3 {
		result.Warnings = append(result.Warnings, wireguardWarning(index, "invalid ClientId base64"))
		return reserved
	}
	tail := decoded[len(decoded)-3:]
	reserved = make([]any, len(tail))
	for i, b := range tail {
		reserved[i] = int(b)
	}
	return reserved
}

// normalizeWireGuard converts the pre-1.12 sing-box wireguard outbound schema
// (server/server_port/peer_public_key/local_address) to the endpoint schema.
func normalizeWireGuard(obj map[string]any) error {
	if _, hasPeers := obj["peers"]; hasPeers {
		return nil
	}
	publicKey := text(obj["peer_public_key"])
	if publicKey == "" {
		if text(obj["private_key"]) == "" {
			return errors.New("wireguard node needs peers or legacy peer_public_key")
		}
		return nil
	}
	peer := map[string]any{"public_key": publicKey, "allowed_ips": []any{"0.0.0.0/0", "::/0"}}
	if obj["reserved"] != nil {
		peer["reserved"] = obj["reserved"]
	}
	if keepalive := obj["persistent_keepalive_interval"]; keepalive != nil {
		peer["persistent_keepalive_interval"] = keepalive
		delete(obj, "persistent_keepalive_interval")
	}
	peer["address"] = cmp.Or(text(obj["server"]), "engage.cloudflareclient.com")
	peer["port"] = 2408
	if port, err := number(obj["server_port"]); err == nil {
		peer["port"] = port
	}
	delete(obj, "server")
	delete(obj, "server_port")
	delete(obj, "peer_public_key")
	delete(obj, "reserved")
	if local := obj["local_address"]; local != nil {
		obj["address"] = local
		delete(obj, "local_address")
	}
	obj["peers"] = []any{peer}
	return nil
}

func wireGuardMissing(obj, peer map[string]any) []string {
	var missing []string
	if text(obj["private_key"]) == "" {
		missing = append(missing, "PrivateKey")
	}
	if prefixList(obj["address"]) == nil {
		missing = append(missing, "Address")
	}
	if text(peer["public_key"]) == "" {
		missing = append(missing, "[Peer] PublicKey")
	} else if peer["address"] == nil || peer["port"] == nil {
		missing = append(missing, "[Peer] Endpoint")
	}
	return missing
}

func wireguardWarning(index int, message string) string {
	return "wireguard line " + strconv.Itoa(index+1) + ": " + message
}

// prefixList returns value as an existing []any, or nil.
func prefixList(value any) []any {
	list, _ := value.([]any)
	return list
}

// appendPrefixes extends a prefix list with comma-separated entries; wireguard
// profiles repeat the key across lines and separate values with commas.
func appendPrefixes(value any, csv string) []any {
	list := prefixList(value)
	for _, entry := range strings.Split(csv, ",") {
		if entry = strings.TrimSpace(entry); entry != "" {
			list = append(list, entry)
		}
	}
	return list
}

func reservedValues(value string) []any {
	fields := strings.Split(value, ",")
	reserved := make([]any, 0, len(fields))
	for _, field := range fields {
		if byteValue, err := strconv.Atoi(strings.TrimSpace(field)); err == nil && byteValue >= 0 && byteValue <= 255 {
			reserved = append(reserved, byteValue)
		}
	}
	return reserved
}
