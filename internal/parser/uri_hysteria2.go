package parser

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// hysteria2Params maps port hopping, obfuscation and bandwidth hints.
func (q *uriQuery) hysteria2Params(obj map[string]any) error {
	obfs := strings.ToLower(q.get("obfs"))
	secret := q.get("obfs-password", "obfsPassword")
	switch obfs {
	case "salamander", "gecko":
		obj["obfs"] = map[string]any{"type": obfs, "password": secret}
	case "", "none":
		if secret != "" {
			return errors.New("Hysteria2 obfs password requires an obfs type")
		}
	default:
		return fmt.Errorf("unsupported Hysteria2 obfs type %q", obfs)
	}
	if ports := q.get("ports", "mport"); ports != "" {
		ranges, err := portRangeList(ports)
		if err != nil {
			return errors.New("invalid Hysteria2 port hopping ranges")
		}
		for i, entry := range ranges {
			if value, ok := entry.(string); ok && !strings.Contains(value, ":") {
				// The kernel expands server_ports entries as ranges only, so
				// a lone port needs the degenerate "n:n" spelling.
				ranges[i] = value + ":" + value
			}
		}
		obj["server_ports"] = ranges
	}
	if interval := q.get("hop-interval", "hopInterval"); interval != "" {
		seconds, err := strconv.Atoi(interval)
		if err != nil || seconds <= 0 {
			return errors.New("invalid Hysteria2 hop interval")
		}
		obj["hop_interval"] = strconv.Itoa(seconds) + "s"
	}
	if up := q.get("up"); up != "" {
		bandwidth, err := parseBandwidth(up)
		if err != nil {
			return err
		}
		obj["up_mbps"] = bandwidth
	}
	if down := q.get("down"); down != "" {
		bandwidth, err := parseBandwidth(down)
		if err != nil {
			return err
		}
		obj["down_mbps"] = bandwidth
	}
	return nil
}
