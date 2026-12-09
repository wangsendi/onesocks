package parser

import (
	"fmt"
	"strings"
)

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
