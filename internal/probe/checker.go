// Package probe executes node health checks: a two-round HEAD latency probe
// and an exit-IP lookup, both dialed through the node's own outbound. Callers
// supply the dialing capability (Runtime) and keep the HTTP surface, result
// storage, and diagnostics caching.
package probe

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"strings"
	"time"

	"onesocks/internal/domain"
)

// Per-kind budgets. Latency wants a quick verdict; the IP check talks to a
// rate-limited upstream that may legitimately take longer.
const (
	latencyTimeout = 5 * time.Second
	ipCheckTimeout = 40 * time.Second
)

// Run executes one probe for nodeID through that node's own outbound, with
// target as the probe URL. A returned error means the probe never ran (the
// runtime could not be pinned); every reachable failure is node data on the
// matching result instead, so callers can cache it like a verdict.
func Run(ctx context.Context, runtime Runtime, nodeID, kind, target string) (*domain.LatencyResult, *domain.IPCheckResult, error) {
	if !ValidKind(kind) {
		return nil, nil, &domain.Error{Code: "invalid_input", Message: "unknown node probe type"}
	}
	lease, err := runtime.AcquireNode(ctx, nodeID)
	if err != nil {
		return nil, nil, err
	}
	defer lease.Close()
	timeout := ipCheckTimeout
	if kind == KindLatency {
		timeout = latencyTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	// Proxy is nil and DialContext is always the selected lease. There is no
	// environment-proxy or direct-dial fallback, including for HTTPS.
	transport := &http.Transport{DialContext: lease.DialContext, DisableKeepAlives: kind != KindLatency}
	defer transport.CloseIdleConnections()
	client := &http.Client{
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	if kind == KindLatency {
		result := checkLatency(ctx, client, target)
		return &result, nil, nil
	}
	result := checkIP(ctx, client, target)
	return nil, &result, nil
}

func checkLatency(ctx context.Context, client *http.Client, target string) domain.LatencyResult {
	result := domain.LatencyResult{}
	var first time.Duration
	for round := 0; round < 2; round++ {
		reused := false
		connections := 0
		trace := &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) {
			reused = info.Reused
			connections++
		}}
		req, err := http.NewRequestWithContext(httptrace.WithClientTrace(ctx, trace), http.MethodHead, target, nil)
		if err != nil {
			result.Error = err.Error()
			break
		}
		start := time.Now()
		response, err := client.Do(req)
		elapsed := time.Since(start)
		if err != nil {
			result.Error = err.Error()
			break
		}
		_ = response.Body.Close()
		if round == 1 && connections > 1 {
			// net/http may replay HEAD on a fresh connection after a reused
			// connection fails. That retry must not hide a failed second round.
			result.Error = "second latency request failed on the reused connection"
			break
		}
		if round == 0 {
			first = elapsed
			if response.Close {
				milliseconds := first.Milliseconds()
				result.Milliseconds = &milliseconds
				result.Warning = "server did not reuse the connection; latency includes connection setup"
				break
			}
			continue
		}
		result.Reused = reused
		if !reused {
			elapsed = first
			result.Warning = "server did not reuse the connection; latency includes connection setup"
		}
		milliseconds := elapsed.Milliseconds()
		result.Milliseconds = &milliseconds
	}
	result.CheckedAt = time.Now().UTC()
	return result
}

func checkIP(ctx context.Context, client *http.Client, target string) (result domain.IPCheckResult) {
	defer func() { result.CheckedAt = time.Now().UTC() }()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, strings.NewReader("{}"))
	if err != nil {
		result.Error = err.Error()
		return result
	}
	req.Header.Set("Content-Type", "application/json")
	response, err := client.Do(req)
	if err != nil {
		result.Error = err.Error()
		return result
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		result.Error = err.Error()
		return result
	}
	if json.Valid(body) {
		result.Data = body
	}
	if response.StatusCode != http.StatusOK {
		result.Error = fmt.Sprintf("IP check returned HTTP %d", response.StatusCode)
		if detail := strings.TrimSpace(string(body)); detail != "" {
			result.Error += ": " + detail
		}
		if retry := response.Header.Get("Retry-After"); retry != "" {
			result.Error += "; Retry-After: " + retry
		}
	} else if result.Data == nil {
		result.Error = "IP check returned invalid JSON"
	} else {
		var data struct {
			IPInfo struct {
				IP string `json:"ip"`
			} `json:"ip_info"`
		}
		if err := json.Unmarshal(result.Data, &data); err != nil || net.ParseIP(data.IPInfo.IP) == nil {
			result.Error = "IP check response did not include a valid ip_info.ip"
		}
	}
	return result
}
