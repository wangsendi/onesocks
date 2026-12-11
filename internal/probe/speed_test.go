package probe

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

// speedClient stands in for the lease-dialed client Run builds: same transport
// shape (no environment proxy, one dial per probe) pointed at a test listener.
func speedClient(t *testing.T, server *httptest.Server) *http.Client {
	t.Helper()
	dialer := &net.Dialer{}
	return &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, network, server.Listener.Addr().String())
		},
		DisableKeepAlives: true,
	}}
}

func TestCheckSpeedCountsKnownBytesUntilBodyEnd(t *testing.T) {
	const payload = 3 * 512 * 1024 // 1.5 MiB, streamed well inside the window
	var method string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		method = r.Method
		w.Header().Set("Content-Length", "1572864")
		chunk := strings.Repeat("x", 64*1024)
		for written := 0; written < payload; written += len(chunk) {
			if _, err := io.WriteString(w, chunk); err != nil {
				return
			}
		}
	}))
	defer server.Close()
	result := checkSpeed(context.Background(), speedClient(t, server), "http://speed.fixture.test/__down", 5*time.Second)
	if result.Error != "" || result.Bytes != payload || result.Mbps == nil || result.Seconds == nil || result.CheckedAt == "" {
		t.Fatalf("speed=%+v", result)
	}
	if method != http.MethodGet {
		t.Fatalf("speed method=%s, want GET", method)
	}
	// The reported rate must be exactly bytes*8/seconds/1e6 over the reported
	// window; the absolute rate is the machine's, not an expectation.
	seconds, mbps := result.Seconds.(float64), result.Mbps.(float64)
	if seconds <= 0 {
		t.Fatalf("elapsed window not reported: %+v", result)
	}
	if want := float64(payload) * 8 / seconds / 1e6; mbps != want {
		t.Fatalf("mbps=%v, want %v (bytes=%d seconds=%v)", mbps, want, result.Bytes, seconds)
	}
	if checked, err := time.Parse(time.RFC3339Nano, result.CheckedAt); err != nil || checked.IsZero() {
		t.Fatalf("checked_at=%q error=%v", result.CheckedAt, err)
	}
}

// stalledBody hands out one chunk the size of the reader's buffer, then blocks
// until the download context ends — the shape of a server streaming slower
// than the window. delivered records how many bytes actually left the reader,
// so the assertion never depends on io.Copy's buffering.
type stalledBody struct {
	ctx       context.Context
	fill      func([]byte) int
	read      bool
	delivered int
}

func (b *stalledBody) Read(p []byte) (int, error) {
	if !b.read {
		b.read = true
		n := b.fill(p)
		b.delivered += n
		return n, nil
	}
	<-b.ctx.Done()
	return 0, b.ctx.Err()
}

func (b *stalledBody) Close() error { return nil }

func TestCheckSpeedStopsAtTheDownloadWindowWithoutError(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var body *stalledBody
		transport := roundTripFunc(func(req *http.Request) (*http.Response, error) {
			body = &stalledBody{ctx: req.Context(), fill: func(p []byte) int {
				for i := range p {
					p[i] = 'x'
				}
				return len(p)
			}}
			return &http.Response{StatusCode: http.StatusOK, Body: body, Header: make(http.Header)}, nil
		})
		started := time.Now()
		result := checkSpeed(context.Background(), &http.Client{Transport: transport}, "http://speed.fixture.test/__down", 10*time.Second)
		elapsed := time.Since(started)
		if result.Error != "" || result.Bytes != int64(body.delivered) || body.delivered == 0 || result.Mbps == nil || result.Seconds == nil {
			t.Fatalf("cutoff treated as failure: %+v", result)
		}
		// Virtual time lands exactly on the window: only the first buffer was
		// counted, so the rate follows from the known bytes and duration.
		if elapsed != 10*time.Second {
			t.Fatalf("elapsed=%v, want exactly the 10s download window", elapsed)
		}
		if want := float64(body.delivered) * 8 / 10 / 1e6; result.Mbps.(float64) != want {
			t.Fatalf("mbps=%v, want %v", result.Mbps, want)
		}
		if result.Seconds.(float64) != 10 {
			t.Fatalf("seconds=%v, want 10", result.Seconds)
		}
	})
}

func TestCheckSpeedRecordsUpstreamHTTPErrors(t *testing.T) {
	for _, status := range []int{http.StatusForbidden, http.StatusNotFound} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(status)
			_, _ = io.WriteString(w, "denied")
		}))
		result := checkSpeed(context.Background(), speedClient(t, server), "http://speed.fixture.test/__down", 5*time.Second)
		server.Close()
		want := fmt.Sprintf("speed test returned HTTP %d: denied", status)
		if result.Error != want || result.Mbps != nil || result.Bytes != 0 || result.Seconds != nil {
			t.Fatalf("HTTP %d accepted as a measurement: %+v", status, result)
		}
	}
}

func TestCheckSpeedDialFailureIsNodeData(t *testing.T) {
	client := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return nil, errors.New("selected proxy is unavailable")
	})}
	result := checkSpeed(context.Background(), client, "http://speed.fixture.test/__down", 5*time.Second)
	if result.Error == "" || !strings.Contains(result.Error, "selected proxy is unavailable") || result.Mbps != nil || result.Seconds != nil || result.Bytes != 0 {
		t.Fatalf("dial failure not recorded as node data: %+v", result)
	}
}

// A budget shorter than the default download window must still leave the
// window inside it: the cutoff clamps to half the budget.
func TestDownloadWindowFitsInsideBudget(t *testing.T) {
	for _, tc := range []struct{ budget, want time.Duration }{
		{DefaultSpeedTimeout, SpeedDownloadDuration},
		{2 * DefaultSpeedTimeout, SpeedDownloadDuration},
		{6 * time.Second, 3 * time.Second},
		{2 * time.Second, time.Second},
	} {
		if got := downloadWindow(tc.budget); got != tc.want {
			t.Errorf("downloadWindow(%v) = %v, want %v", tc.budget, got, tc.want)
		}
	}
}

// The speed probe must travel through the node's lease like the other kinds,
// returning only the speed result.
func TestSpeedRunTravelsThroughTheLease(t *testing.T) {
	t.Setenv("HTTP_PROXY", "http://proxy.fixture.invalid:9090")
	const chunk = "x"
	requests := make(chan *http.Request, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests <- r.Clone(context.Background())
		_, _ = io.WriteString(w, strings.Repeat(chunk, 1<<20))
	}))
	defer server.Close()
	type dial struct{ network, address string }
	dials := make(chan dial, 1)
	runtime := &stubRuntime{dial: func(ctx context.Context, network, address string) (net.Conn, error) {
		dials <- dial{network, address}
		return (&net.Dialer{}).DialContext(ctx, network, server.Listener.Addr().String())
	}}
	latency, ipCheck, speed, err := Run(context.Background(), runtime, "n_1", KindSpeed, "http://speed.fixture.test/__down", DefaultTimeouts())
	if err != nil || latency != nil || ipCheck != nil || speed == nil || speed.Error != "" || speed.Bytes != 1<<20 || speed.Mbps == nil {
		t.Fatalf("speed=%+v latency=%+v ipCheck=%+v error=%v", speed, latency, ipCheck, err)
	}
	call := <-dials
	if call.network != "tcp" || !strings.HasSuffix(call.address, ".fixture.test:80") {
		t.Fatalf("dial bypassed the lease: %+v", call)
	}
	request := <-requests
	if request.Method != http.MethodGet {
		t.Fatalf("speed method=%s, want GET", request.Method)
	}
	requireLeasesReleased(t, runtime)
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
