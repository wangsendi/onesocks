package probe

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"onesocks/internal/domain"
)

// stubRuntime hands out leases that record every dial, standing in for the
// service's generation-pinned lease.
type stubRuntime struct {
	dial   func(ctx context.Context, network, address string) (net.Conn, error)
	fail   error
	leases []*stubLease
}

func (r *stubRuntime) AcquireNode(context.Context, string) (domain.Lease, error) {
	if r.fail != nil {
		return nil, r.fail
	}
	lease := &stubLease{runtime: r}
	r.leases = append(r.leases, lease)
	return lease, nil
}

type stubLease struct {
	runtime *stubRuntime
	dials   int
	closed  bool
}

func (l *stubLease) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	l.dials++
	return l.runtime.dial(ctx, network, address)
}

func (l *stubLease) Close() error { l.closed = true; return nil }

func requireLeasesReleased(t *testing.T, runtime *stubRuntime) {
	t.Helper()
	for i, lease := range runtime.leases {
		if !lease.closed {
			t.Fatalf("lease %d was not released", i)
		}
	}
}

func TestProbeRunsTravelThroughTheLeaseConnection(t *testing.T) {
	t.Setenv("HTTP_PROXY", "http://proxy.fixture.invalid:9090")
	t.Setenv("HTTPS_PROXY", "http://proxy.fixture.invalid:9090")
	const (
		latencyTarget = "http://latency.fixture.test/latency"
		ipTarget      = "http://iplogs.fixture.test/v1/check"
		ipBody        = `{ "ip_info": {"ip": "203.0.113.8"}, "mode": "full", "data": {"score": 0.7, "token": "retained"} }`
	)
	var redirects atomic.Int32
	redirect := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { redirects.Add(1) }))
	defer redirect.Close()
	requests := make(chan *http.Request, 8)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests <- r.Clone(context.Background())
		if r.URL.Path == "/latency" {
			if r.Method != http.MethodHead {
				t.Errorf("latency method=%s", r.Method)
			}
			w.Header().Set("Location", redirect.URL)
			w.WriteHeader(http.StatusFound)
			return
		}
		body, _ := io.ReadAll(r.Body)
		if r.Method != http.MethodPost || string(body) != "{}" || r.Header.Get("Content-Type") != "application/json" || r.URL.RawQuery != "" {
			t.Errorf("IP request: method=%s body=%q headers=%v query=%q", r.Method, body, r.Header, r.URL.RawQuery)
		}
		_, _ = io.WriteString(w, ipBody)
	}))
	defer server.Close()
	type dial struct{ network, address string }
	dials := make(chan dial, 8)
	runtime := &stubRuntime{dial: func(ctx context.Context, network, address string) (net.Conn, error) {
		dials <- dial{network, address}
		return (&net.Dialer{}).DialContext(ctx, network, server.Listener.Addr().String())
	}}
	latency, _, _, err := Run(context.Background(), runtime, "n_1", KindLatency, latencyTarget, Timeouts{Latency: 5 * time.Second, IPCheck: 40 * time.Second})
	if err != nil || latency.Error != "" || latency.Milliseconds == nil || !latency.Reused || latency.Warning != "" || latency.CheckedAt.IsZero() {
		t.Fatalf("latency=%+v error=%v", latency, err)
	}
	first, second := <-requests, <-requests
	if first.RemoteAddr != second.RemoteAddr || len(dials) != 1 || redirects.Load() != 0 {
		t.Fatalf("HEAD rounds did not reuse one lease connection or followed a redirect: first=%s second=%s dials=%d redirects=%d", first.RemoteAddr, second.RemoteAddr, len(dials), redirects.Load())
	}
	// Later probes build a fresh transport, so an earlier probe's connection is
	// never reused even for the same node and kind.
	if _, _, _, err := Run(context.Background(), runtime, "n_1", KindLatency, latencyTarget, Timeouts{Latency: 5 * time.Second, IPCheck: 40 * time.Second}); err != nil {
		t.Fatal(err)
	}
	<-requests
	<-requests
	if len(dials) != 2 {
		t.Fatal("a later probe reused an earlier probe connection")
	}
	_, ipCheck, _, err := Run(context.Background(), runtime, "n_1", KindIPCheck, ipTarget, Timeouts{Latency: 5 * time.Second, IPCheck: 40 * time.Second})
	if err != nil || ipCheck.Error != "" || string(ipCheck.Data) != ipBody || ipCheck.CheckedAt.IsZero() {
		t.Fatalf("IP check=%+v error=%v", ipCheck, err)
	}
	<-requests
	if len(dials) != 3 {
		t.Fatalf("unexpected connection count=%d", len(dials))
	}
	for range 3 {
		call := <-dials
		// The lease is dialed with the target hostname: no environment proxy
		// and no local resolution, including for the plain-HTTP fixtures.
		if call.network != "tcp" || !strings.HasSuffix(call.address, ".fixture.test:80") {
			t.Fatalf("dial bypassed the lease: %+v", call)
		}
	}
	requireLeasesReleased(t, runtime)
}

func TestLatencyConnectionCloseFallbackAndSecondRoundFailure(t *testing.T) {
	for _, closeFirst := range []bool{true, false} {
		t.Run(map[bool]string{true: "connection close fallback", false: "second round fails"}[closeFirst], func(t *testing.T) {
			var requests atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				count := requests.Add(1)
				if count == 1 {
					if closeFirst {
						w.Header().Set("Connection", "close")
					}
					w.WriteHeader(http.StatusServiceUnavailable)
					return
				}
				if count == 2 {
					conn, _, _ := w.(http.Hijacker).Hijack()
					_ = conn.Close()
					return
				}
				// A successful automatic retry must not hide the second
				// round's connection failure.
				w.WriteHeader(http.StatusNoContent)
			}))
			defer server.Close()
			runtime := &stubRuntime{dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, network, server.Listener.Addr().String())
			}}
			latency, _, _, err := Run(context.Background(), runtime, "n_1", KindLatency, "http://latency.fixture.test/latency", DefaultTimeouts())
			if err != nil || latency == nil {
				t.Fatalf("probe: %+v %v", latency, err)
			}
			if closeFirst {
				if latency.Milliseconds == nil || latency.Reused || latency.Warning == "" || latency.Error != "" || requests.Load() != 1 {
					t.Fatalf("fallback result=%+v requests=%d", latency, requests.Load())
				}
			} else if latency.Error == "" || latency.Milliseconds != nil {
				t.Fatalf("first round was incorrectly used after second failed: %+v", latency)
			}
			requireLeasesReleased(t, runtime)
		})
	}
}

func TestDialFailureIsNodeDataWithoutDirectFallback(t *testing.T) {
	t.Setenv("HTTP_PROXY", "http://proxy.fixture.invalid:9090")
	t.Setenv("HTTPS_PROXY", "http://proxy.fixture.invalid:9090")
	var direct atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { direct.Add(1) }))
	defer target.Close()
	runtime := &stubRuntime{dial: func(context.Context, string, string) (net.Conn, error) {
		return nil, errors.New("selected proxy is unavailable")
	}}
	for _, kind := range []string{KindLatency, KindIPCheck} {
		latency, ipCheck, _, err := Run(context.Background(), runtime, "n_1", kind, target.URL, DefaultTimeouts())
		if err != nil {
			t.Fatal(err)
		}
		if kind == KindLatency && (latency == nil || latency.Milliseconds != nil || !strings.Contains(latency.Error, "selected proxy is unavailable")) {
			t.Fatalf("latency failure not returned as node data: %+v", latency)
		}
		if kind == KindIPCheck && (ipCheck == nil || ipCheck.Data != nil || !strings.Contains(ipCheck.Error, "selected proxy is unavailable")) {
			t.Fatalf("IP failure not returned as node data: %+v", ipCheck)
		}
	}
	if direct.Load() != 0 {
		t.Fatal("dial failure fell back to direct")
	}
	requireLeasesReleased(t, runtime)
}

func TestIPCheckPreservesUpstreamErrorAndRetryAfter(t *testing.T) {
	const body = `{"error":"rate limit exceeded","mode":"fast"}`
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		w.Header().Set("Retry-After", "60")
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = io.WriteString(w, body)
	}))
	defer server.Close()
	runtime := &stubRuntime{dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, server.Listener.Addr().String())
	}}
	_, ipCheck, _, err := Run(context.Background(), runtime, "n_1", KindIPCheck, "http://iplogs.fixture.test/v1/check", DefaultTimeouts())
	if err != nil || ipCheck == nil || string(ipCheck.Data) != body || !strings.Contains(ipCheck.Error, "rate limit exceeded") || !strings.Contains(ipCheck.Error, "Retry-After: 60") || requests.Load() != 1 {
		t.Fatalf("upstream error lost or retried: %+v error=%v requests=%d", ipCheck, err, requests.Load())
	}
	requireLeasesReleased(t, runtime)
}

func TestIPCheckRejectsInvalidSuccessfulResponses(t *testing.T) {
	for _, body := range []string{`not json`, `{}`, `{"ip_info":{"ip":"invalid"}}`, `{"error":"upstream failed"}`} {
		t.Run(body, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = io.WriteString(w, body)
			}))
			defer server.Close()
			runtime := &stubRuntime{dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, network, server.Listener.Addr().String())
			}}
			_, ipCheck, _, err := Run(context.Background(), runtime, "n_1", KindIPCheck, "http://iplogs.fixture.test/v1/check", DefaultTimeouts())
			if err != nil || ipCheck == nil || ipCheck.Error == "" {
				t.Fatalf("malformed success accepted: %+v error=%v", ipCheck, err)
			}
			if body != "not json" && string(ipCheck.Data) != body {
				t.Fatal("valid JSON was not preserved despite missing IP")
			}
			requireLeasesReleased(t, runtime)
		})
	}
}

func TestRunRejectsUnknownProbeKindWithoutLeasing(t *testing.T) {
	runtime := &stubRuntime{dial: func(context.Context, string, string) (net.Conn, error) {
		t.Fatal("unknown kind dialed the lease")
		return nil, nil
	}}
	latency, ipCheck, speed, err := Run(context.Background(), runtime, "n_1", "traceroute", "http://fixture.test/target", DefaultTimeouts())
	if latency != nil || ipCheck != nil || speed != nil || err == nil {
		t.Fatalf("unknown kind ran a probe: %+v %+v %+v %v", latency, ipCheck, speed, err)
	}
	var detail *domain.Error
	if !errors.As(err, &detail) || detail.Code != "invalid_input" {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(runtime.leases) != 0 {
		t.Fatal("unknown kind acquired a lease")
	}
}

func TestRunAppliesPerKindTimeouts(t *testing.T) {
	for _, tc := range []struct {
		kind string
		want time.Duration
	}{
		{KindLatency, 5 * time.Second},
		{KindIPCheck, 40 * time.Second},
		{KindSpeed, 20 * time.Second},
	} {
		synctest.Test(t, func(t *testing.T) {
			started := time.Now()
			runtime := &stubRuntime{dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
				<-ctx.Done()
				return nil, ctx.Err()
			}}
			latency, ipCheck, speed, err := Run(context.Background(), runtime, "n_1", tc.kind, "http://fixture.test/target", Timeouts{Latency: tc.want, IPCheck: tc.want, Speed: tc.want})
			if err != nil {
				t.Fatal(err)
			}
			// The hung dial must fail on the kind's own budget, and the
			// failure is node data rather than a Run error.
			elapsed := time.Since(started)
			if elapsed < tc.want || elapsed >= tc.want+30*time.Second {
				t.Fatalf("%s budget = %v, want %v", tc.kind, elapsed, tc.want)
			}
			if tc.kind == KindIPCheck {
				if ipCheck == nil || ipCheck.Error == "" || ipCheck.Data != nil {
					t.Fatalf("IP timeout not recorded: %+v", ipCheck)
				}
				return
			}
			if tc.kind == KindSpeed {
				if speed == nil || speed.Error == "" || speed.Mbps != nil || speed.Bytes != 0 {
					t.Fatalf("speed timeout not recorded: %+v", speed)
				}
				return
			}
			if latency == nil || latency.Error == "" || latency.Milliseconds != nil {
				t.Fatalf("latency timeout not recorded: %+v", latency)
			}
		})
	}
}
