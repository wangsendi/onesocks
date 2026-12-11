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
	"sync/atomic"
	"time"

	"onesocks/internal/domain"
)

// Run executes one probe for nodeID through that node's own outbound, with
// target as the probe URL. A returned error means the probe never ran (the
// runtime could not be pinned); every reachable failure is node data on the
// matching result instead, so callers can cache it like a verdict. Exactly
// one of the results is non-nil, matching kind.
func Run(ctx context.Context, runtime Runtime, nodeID, kind, target string, timeouts Timeouts) (*domain.LatencyResult, *domain.IPCheckResult, *domain.SpeedResult, error) {
	if !ValidKind(kind) {
		return nil, nil, nil, &domain.Error{Code: "invalid_input", Message: "unknown node probe type"}
	}
	lease, err := runtime.AcquireNode(ctx, nodeID)
	if err != nil {
		return nil, nil, nil, err
	}
	defer lease.Close()
	timeout := timeouts.IPCheck
	switch kind {
	case KindLatency:
		timeout = timeouts.Latency
	case KindSpeed:
		timeout = timeouts.Speed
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
		return &result, nil, nil, nil
	}
	if kind == KindSpeed {
		result := checkSpeed(ctx, client, target, downloadWindow(timeout))
		return nil, nil, &result, nil
	}
	result := checkIP(ctx, client, target)
	return nil, &result, nil, nil
}

// downloadWindow clamps the speed download cutoff into the kind's budget so
// the window always ends before the probe context does; the remaining budget
// stays headroom for dialing and TLS through the node's tunnel.
func downloadWindow(timeout time.Duration) time.Duration {
	if half := timeout / 2; half < SpeedDownloadDuration {
		return half
	}
	return SpeedDownloadDuration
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

// checkSpeed downloads target through the node's client, counting every byte
// streamed until the body ends or the download window elapses, and reports the
// average megabits per second over the streaming phase. The window cutoff is
// the planned stop, not a failure; only an unreachable or unreadable target
// becomes node data, with Mbps and Seconds left unset.
func checkSpeed(ctx context.Context, client *http.Client, target string, duration time.Duration) (result domain.SpeedResult) {
	defer func() { result.CheckedAt = time.Now().UTC().Format(time.RFC3339Nano) }()
	// The request runs on a context the probe budget bounds until headers
	// arrive; the window timer below then ends the streaming phase, while the
	// remaining budget stays headroom for dialing and TLS through the tunnel.
	download, cancel := context.WithCancel(ctx)
	defer cancel()
	req, err := http.NewRequestWithContext(download, http.MethodGet, target, nil)
	if err != nil {
		result.Error = err.Error()
		return result
	}
	response, err := client.Do(req)
	if err != nil {
		result.Error = err.Error()
		return result
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		detail, _ := io.ReadAll(io.LimitReader(response.Body, 4096))
		result.Error = fmt.Sprintf("speed test returned HTTP %d", response.StatusCode)
		if text := strings.TrimSpace(string(detail)); text != "" {
			result.Error += ": " + text
		}
		return result
	}
	var cutoff atomic.Bool
	timer := time.AfterFunc(duration, func() { cutoff.Store(true); cancel() })
	defer timer.Stop()
	start := time.Now()
	total, copyErr := io.Copy(io.Discard, response.Body)
	elapsed := time.Since(start)
	result.Bytes = total
	// The window timer is the planned cutoff; any other interruption (the
	// probe budget expiring, caller cancellation, a broken tunnel) is data.
	if copyErr != nil && !cutoff.Load() {
		result.Error = copyErr.Error()
		return result
	}
	if elapsed > 0 {
		result.Seconds = elapsed.Seconds()
		result.Mbps = float64(total) * 8 / elapsed.Seconds() / 1e6
	}
	return result
}
