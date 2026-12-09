package service

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"onesocks/internal/store"
	"onesocks/internal/warp"

	"github.com/sagernet/sing/common/control"
)

// source produces the node content for a subscription. The subscription URL
// prefix resolves to one implementation, so adding a content source means
// adding a resolver case instead of another special case in the fetch path.
type source interface {
	// kind names the source ("url", "manual", "warp-pool") for warnings and
	// diagnostics.
	kind() string
	// fetch produces the raw subscription content, or nil when the source
	// manages its nodes itself (manual imports, the WARP pool) and a refresh
	// only refreshes the bookkeeping. Non-nil content, possibly empty, is
	// parsed by the caller, which leaves the subscription untouched when the
	// parse fails.
	fetch(ctx context.Context, sub *store.Subscription) (content []byte, warnings []string, err error)
	// refreshable reports whether periodic refresh makes sense for this kind
	// of source. The scheduler keys on the subscription's refresh interval,
	// which manual imports carry as "0"; this records the same intent on the
	// source itself.
	refreshable() bool
}

// resolveSource dispatches on the subscription URL prefix. Anything that is
// neither a registered WARP pool nor a manual import is fetched over HTTP.
func (m *Manager) resolveSource(sub *store.Subscription) source {
	switch {
	case strings.HasPrefix(sub.URL, warp.PoolURL):
		return warpPoolSource{}
	case strings.HasPrefix(sub.URL, manualURLPrefix):
		return manualSource{}
	default:
		return urlSource{m}
	}
}

// urlSource fetches subscription content from a provider URL over HTTP.
type urlSource struct{ m *Manager }

func (urlSource) kind() string      { return "url" }
func (urlSource) refreshable() bool { return true }

func (s urlSource) fetch(ctx context.Context, sub *store.Subscription) ([]byte, []string, error) {
	m := s.m
	ctx, cancel := context.WithTimeout(ctx, m.options.FetchTimeout)
	defer cancel()
	stop := context.AfterFunc(m.ctx, cancel)
	defer stop()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, sub.URL, nil)
	if err != nil {
		return nil, nil, coded("fetch_failed", "could not create subscription request: "+err.Error())
	}
	req.Header.Set("User-Agent", "OneSocks/"+m.options.Version)
	resp, err := m.client.Do(req)
	if err == nil && resp.StatusCode == http.StatusForbidden {
		// Some providers only serve subscriptions to recognized proxy clients.
		_ = resp.Body.Close()
		req = req.Clone(ctx)
		req.Header.Set("User-Agent", "sing-box")
		resp, err = m.client.Do(req)
	}
	if err != nil {
		return nil, nil, coded("fetch_failed", "subscription fetch failed: "+err.Error())
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, nil, coded("fetch_failed", fmt.Sprintf("subscription returned HTTP %d", resp.StatusCode))
	}
	// net/http negotiates and decodes gzip. Reject any encoding left over
	// before handing the payload to the subscription parser.
	switch strings.ToLower(resp.Header.Get("Content-Encoding")) {
	case "", "identity":
	default:
		return nil, nil, coded("fetch_failed", "unsupported subscription content encoding")
	}
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, nil, coded("fetch_failed", "could not read subscription body: "+err.Error())
	}
	// Traffic metadata exists only in the response headers, so the source
	// applies it while it still holds the response. The caller discards the
	// subscription on any later parse failure, so an early write is invisible.
	sub.Traffic = parseSubscriptionTraffic(resp.Header.Values("Subscription-Userinfo"))
	return data, nil, nil
}

// manualSource serves subscriptions imported from pasted content. They have no
// fetch source: a refresh reports the manual-import notice and the caller
// refreshes only the bookkeeping.
type manualSource struct{}

func (manualSource) kind() string      { return "manual" }
func (manualSource) refreshable() bool { return false }

func (manualSource) fetch(context.Context, *store.Subscription) ([]byte, []string, error) {
	return nil, []string{ManualNoRefreshWarning}, nil
}

// warpPoolNoRefreshWarning explains why refreshing the managed pool keeps its
// nodes.
const warpPoolNoRefreshWarning = "registered WARP identities ignore refreshes; extend the pool through the register endpoint"

// warpPoolSource serves the registered WARP pool under warp://pool. The pool
// holds machine-generated identities; refreshing keeps its nodes and points at
// the register endpoint instead of refetching anything. The pool is still
// scheduled (it carries a refresh interval) and a refresh only refreshes the
// bookkeeping.
type warpPoolSource struct{}

func (warpPoolSource) kind() string      { return "warp-pool" }
func (warpPoolSource) refreshable() bool { return true }

func (warpPoolSource) fetch(context.Context, *store.Subscription) ([]byte, []string, error) {
	return nil, []string{warpPoolNoRefreshWarning}, nil
}

// newSubscriptionTransport carries subscription fetches; optional interface
// binding keeps them off a TUN device alongside node traffic.
func newSubscriptionTransport(options Options) *http.Transport {
	transport := &http.Transport{
		TLSHandshakeTimeout: 10 * time.Second,
	}
	if options.OutboundInterface != "" {
		transport.DialContext = newBoundSubscriptionDialer(options).DialContext
	}
	return transport
}

func newBoundSubscriptionDialer(options Options) *net.Dialer {
	dialer := &net.Dialer{
		Timeout:   options.FetchTimeout,
		KeepAlive: 30 * time.Second,
		Control:   control.BindToInterface(control.NewDefaultInterfaceFinder(), options.OutboundInterface, -1),
	}
	dialer.Resolver = &net.Resolver{
		PreferGo: true,
		// Resolver.Dial supplies a numeric DNS server address, so this also
		// binds DNS without recursively resolving the DNS server itself.
		Dial: dialer.DialContext,
	}
	return dialer
}
