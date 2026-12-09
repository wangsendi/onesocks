package parser

import (
	"fmt"
	"strings"
)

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
