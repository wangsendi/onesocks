package service

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"onesocks/internal/domain"
	"onesocks/internal/parser"
	"onesocks/internal/store"
	"onesocks/internal/warp"

	"github.com/sagernet/sing/common/control"
)

func (m *Manager) prepare(sub store.Subscription) (store.Subscription, error) {
	if strings.TrimSpace(sub.Name) == "" {
		return sub, coded("invalid_input", "subscription name must not be empty")
	}
	// Normalize labels for deduplication when possible, but let the HTTP client
	// attempt the URL and report any unsupported or malformed URL as fetch_failed.
	if u, err := url.Parse(sub.URL); err == nil {
		u.Fragment, u.RawFragment = "", ""
		sub.URL = u.String()
	}
	if sub.RefreshInterval == "" {
		sub.RefreshInterval = m.options.RefreshInterval.String()
	}
	// "0" (or any zero duration) is the canonical "never auto-refresh": manual
	// imports persist with it and the scheduler treats it as unschedulable.
	if d, err := time.ParseDuration(sub.RefreshInterval); err != nil || d < 0 {
		return sub, coded("invalid_input", "refresh_interval must be zero or a positive duration")
	}
	return sub, nil
}

func checkConflict(s store.State, sub store.Subscription) error {
	for _, other := range s.Subscriptions {
		if other.ID != sub.ID && (other.Name == sub.Name || other.URL == sub.URL) {
			return coded("conflict", "subscription name or URL already exists")
		}
	}
	return nil
}

func (m *Manager) Create(ctx context.Context, in domain.SubscriptionInput) (domain.MutationResult, error) {
	var id [10]byte
	if _, err := rand.Read(id[:]); err != nil {
		return domain.MutationResult{}, coded("storage_failed", "could not allocate subscription ID")
	}
	if in.Name == "" {
		in.Name = "subscription-" + hex.EncodeToString(id[:4])
	}
	sub, err := m.prepare(store.Subscription{ID: "s_" + hex.EncodeToString(id[:]), Name: in.Name, URL: in.URL, RefreshInterval: in.RefreshInterval})
	if err != nil {
		return domain.MutationResult{}, err
	}
	if err := m.begin(ctx); err != nil {
		return domain.MutationResult{}, err
	}
	defer m.end()
	s := m.current()
	if err := checkConflict(s, sub); err != nil {
		return domain.MutationResult{}, err
	}
	warnings, err := m.fetch(ctx, &sub)
	if err != nil {
		return domain.MutationResult{}, err
	}
	s.Subscriptions = append(s.Subscriptions, sub)
	if err = m.commit(ctx, s, sub.ID); err != nil {
		return domain.MutationResult{}, err
	}
	return domain.MutationResult{Subscription: info(sub), Generation: s.Generation + 1, Warnings: warnings}, nil
}

func (m *Manager) Update(ctx context.Context, id string, p domain.SubscriptionPatch) (domain.MutationResult, error) {
	if err := m.begin(ctx); err != nil {
		return domain.MutationResult{}, err
	}
	defer m.end()
	s := m.current()
	i := find(s, id)
	if i < 0 {
		return domain.MutationResult{}, coded("not_found", "subscription not found")
	}
	sub := s.Subscriptions[i]
	if p.Name != nil {
		sub.Name = *p.Name
	}
	if p.URL != nil {
		sub.URL = *p.URL
	}
	if p.RefreshInterval != nil {
		sub.RefreshInterval = *p.RefreshInterval
	}
	sub, err := m.prepare(sub)
	if err != nil {
		return domain.MutationResult{}, err
	}
	if err := checkConflict(s, sub); err != nil {
		return domain.MutationResult{}, err
	}
	var warnings []string
	if sub.URL != s.Subscriptions[i].URL {
		warnings, err = m.fetch(ctx, &sub)
		if err != nil {
			return domain.MutationResult{}, err
		}
	}
	s.Subscriptions[i] = sub
	if err := m.commit(ctx, s, id); err != nil {
		return domain.MutationResult{}, err
	}
	return domain.MutationResult{Subscription: info(sub), Generation: s.Generation + 1, Warnings: warnings}, nil
}

func (m *Manager) Refresh(ctx context.Context, id string) (domain.MutationResult, error) {
	if err := m.begin(ctx); err != nil {
		return domain.MutationResult{}, err
	}
	defer m.end()
	s := m.current()
	i := find(s, id)
	if i < 0 {
		return domain.MutationResult{}, coded("not_found", "subscription not found")
	}
	sub := s.Subscriptions[i]
	warnings, err := m.fetch(ctx, &sub)
	if err != nil {
		m.recordFailure(s, i, err)
		return domain.MutationResult{}, err
	}
	s.Subscriptions[i] = sub
	if err = m.commit(ctx, s, id); err != nil {
		m.recordFailure(m.current(), i, err)
		return domain.MutationResult{}, err
	}
	return domain.MutationResult{Subscription: info(sub), Generation: s.Generation + 1, Warnings: warnings}, nil
}

func (m *Manager) Delete(ctx context.Context, id string) error {
	if err := m.begin(ctx); err != nil {
		return err
	}
	defer m.end()
	s := m.current()
	i := find(s, id)
	if i < 0 {
		return coded("not_found", "subscription not found")
	}
	s.Subscriptions = append(s.Subscriptions[:i], s.Subscriptions[i+1:]...)
	return m.commit(ctx, s, id)
}

// subscriptionByID returns a snapshot of one subscription from the published
// state, reporting false for unknown IDs.
func (m *Manager) subscriptionByID(id string) (store.Subscription, bool) {
	s := m.current()
	i := find(s, id)
	if i < 0 {
		return store.Subscription{}, false
	}
	return s.Subscriptions[i], true
}

// notFound reports whether err is the coded error for a missing subscription.
func notFound(err error) bool {
	var coded *domain.Error
	return errors.As(err, &coded) && coded.Code == "not_found"
}

// RefreshSubscriptions refreshes the supplied subscriptions sequentially,
// continuing past individual failures. Unknown or blank IDs are ignored and
// appear neither in the results nor in the errors. Each listed subscription
// carries its state after the attempt, so a failed one is listed with the
// recorded failure and also reported as an "id: message" error entry; warnings
// (manual imports explain their no-op) come back prefixed with the name.
func (m *Manager) RefreshSubscriptions(ctx context.Context, ids []string) (domain.SubscriptionBatch, error) {
	batch := domain.SubscriptionBatch{Subscriptions: []domain.SubscriptionInfo{}}
	for _, id := range cleanIDs(ids) {
		if _, ok := m.subscriptionByID(id); !ok {
			continue
		}
		name := ""
		result, err := m.Refresh(ctx, id)
		if err != nil && !notFound(err) {
			// not_found means the subscription was deleted while the batch ran;
			// like an unknown ID it is silently skipped.
			batch.Errors = append(batch.Errors, id+": "+err.Error())
		}
		if sub, ok := m.subscriptionByID(id); ok {
			name = sub.Name
			batch.Subscriptions = append(batch.Subscriptions, info(sub))
		}
		for _, warning := range result.Warnings {
			batch.Warnings = append(batch.Warnings, name+": "+warning)
		}
	}
	return batch, nil
}

// DeleteSubscriptions deletes the supplied subscriptions and returns how many
// were removed. Unknown or blank IDs are ignored; the first storage or
// lifecycle failure aborts the batch and is reported with the partial count.
func (m *Manager) DeleteSubscriptions(ctx context.Context, ids []string) (int, error) {
	deleted := 0
	for _, id := range cleanIDs(ids) {
		if _, ok := m.subscriptionByID(id); !ok {
			continue
		}
		err := m.Delete(ctx, id)
		if err != nil {
			// not_found means another request deleted it first; the ID is gone
			// either way and stays uncounted.
			if !notFound(err) {
				return deleted, err
			}
			continue
		}
		deleted++
	}
	return deleted, nil
}

func (m *Manager) fetch(ctx context.Context, sub *store.Subscription) ([]string, error) {
	// Registered WARP pools hold machine-generated identities; refreshing
	// keeps their nodes and points at the register endpoint instead.
	if strings.HasPrefix(sub.URL, warp.PoolURL) {
		now := time.Now().UTC()
		sub.LastAttemptAt, sub.LastSuccessAt, sub.LastError = &now, &now, ""
		return []string{"registered WARP identities ignore refreshes; extend the pool through the register endpoint"}, nil
	}
	// Manually imported content has no fetch source; a refresh only touches the
	// timestamps and reports why the nodes cannot change.
	if strings.HasPrefix(sub.URL, manualURLPrefix) {
		now := time.Now().UTC()
		sub.LastAttemptAt, sub.LastSuccessAt, sub.LastError = &now, &now, ""
		return []string{ManualNoRefreshWarning}, nil
	}
	ctx, cancel := context.WithTimeout(ctx, m.options.FetchTimeout)
	defer cancel()
	stop := context.AfterFunc(m.ctx, cancel)
	defer stop()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, sub.URL, nil)
	if err != nil {
		return nil, coded("fetch_failed", "could not create subscription request: "+err.Error())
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
		return nil, coded("fetch_failed", "subscription fetch failed: "+err.Error())
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, coded("fetch_failed", fmt.Sprintf("subscription returned HTTP %d", resp.StatusCode))
	}
	// net/http negotiates and decodes gzip. Reject any encoding left over
	// before passing the response body to the subscription parser.
	switch strings.ToLower(resp.Header.Get("Content-Encoding")) {
	case "", "identity":
	default:
		return nil, coded("fetch_failed", "unsupported subscription content encoding")
	}
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, coded("fetch_failed", "could not read subscription body: "+err.Error())
	}
	result, err := parser.Parse(data)
	if err != nil {
		message := err.Error()
		if len(result.Warnings) > 0 {
			message += "; " + strings.Join(result.Warnings, "; ")
		}
		return nil, coded("parse_failed", message)
	}
	now := time.Now().UTC()
	sub.Nodes = domain.UniqueNodes(result.Nodes)
	sub.LastAttemptAt = &now
	sub.LastSuccessAt = &now
	sub.LastError = ""
	sub.Traffic = parseSubscriptionTraffic(resp.Header.Values("Subscription-Userinfo"))
	return result.Warnings, nil
}

func (m *Manager) recordFailure(s store.State, i int, err error) {
	now := time.Now().UTC()
	s.Subscriptions[i].LastAttemptAt = &now
	s.Subscriptions[i].LastError = err.Error()
	if err := m.store.RecordFailure(m.ctx, s.Subscriptions[i].ID, now, err.Error()); err != nil {
		slog.Warn("could not persist refresh failure", "subscription_id", s.Subscriptions[i].ID, "error", err)
	}
	m.mu.Lock()
	m.state = s
	m.mu.Unlock()
}

func info(sub store.Subscription) domain.SubscriptionInfo {
	return domain.SubscriptionInfo{ID: sub.ID, Name: sub.Name, URL: sub.URL, RefreshInterval: sub.RefreshInterval, LastAttemptAt: sub.LastAttemptAt, LastSuccessAt: sub.LastSuccessAt, LastError: sub.LastError, NodeCount: len(sub.Nodes), Stale: sub.LastError != "", Traffic: sub.Traffic.Clone()}
}

func (m *Manager) Subscriptions() []domain.SubscriptionInfo {
	m.mu.RLock()
	defer m.mu.RUnlock()
	items := make([]domain.SubscriptionInfo, 0, len(m.state.Subscriptions))
	for _, s := range m.state.Subscriptions {
		items = append(items, info(s))
	}
	return items
}

// Start schedules refreshes with a timer computed from the persisted last
// attempt times instead of polling on a fixed ticker. commit wakes the
// scheduler whenever the subscription set changes, so a subscription added or
// rescheduled at runtime is honored immediately rather than after the current
// sleep expires.
func (m *Manager) Start() {
	m.background.Go(func() {
		for {
			due, scheduled := m.nextDue(time.Now())
			var timer *time.Timer
			var timerC <-chan time.Time
			if scheduled {
				delay := time.Until(due)
				if delay < time.Second {
					// A due-now subscription is refreshed right after this wait;
					// the clamp keeps an always-due pool from busy-looping.
					delay = time.Second
				}
				timer = time.NewTimer(delay)
				timerC = timer.C
			}
			select {
			case <-m.ctx.Done():
				if timer != nil {
					timer.Stop()
				}
				return
			case <-m.refreshWake:
				// The schedule may have moved closer; discard the stale sleep
				// and recompute from the newly published state.
				if timer != nil {
					timer.Stop()
				}
				continue
			case <-timerC:
			}
			m.refreshDue(time.Now())
		}
	})
}

// wakeScheduler nudges the refresh loop after commit published a new state.
// The send is non-blocking because the single-slot channel coalesces bursts:
// any wake makes the loop recompute the entire schedule, so dropping extra
// signals loses nothing.
func (m *Manager) wakeScheduler() {
	select {
	case m.refreshWake <- struct{}{}:
	default:
	}
}

// nextDue returns the soonest refresh time across subscriptions and whether
// there is anything to schedule. A subscription never attempted (nil
// LastAttemptAt) is due immediately, matching refreshDue. Subscriptions whose
// interval parses to zero (manual imports, or "0" set explicitly) never
// schedule a refresh.
func (m *Manager) nextDue(now time.Time) (time.Time, bool) {
	var due time.Time
	found := false
	for _, sub := range m.current().Subscriptions {
		interval, err := time.ParseDuration(sub.RefreshInterval)
		if err != nil {
			interval = m.options.RefreshInterval
		}
		if interval <= 0 {
			continue
		}
		d := now
		if sub.LastAttemptAt != nil {
			d = sub.LastAttemptAt.Add(interval)
		}
		if !found || d.Before(due) {
			due, found = d, true
		}
	}
	return due, found
}

func (m *Manager) refreshDue(now time.Time) {
	for _, sub := range m.current().Subscriptions {
		interval, err := time.ParseDuration(sub.RefreshInterval)
		if err != nil {
			interval = m.options.RefreshInterval
		}
		if interval <= 0 {
			continue
		}
		if sub.LastAttemptAt != nil && now.Sub(*sub.LastAttemptAt) < interval {
			continue
		}
		if _, err := m.Refresh(m.ctx, sub.ID); err != nil && m.ctx.Err() == nil {
			slog.Warn("subscription refresh failed", "subscription_id", sub.ID, "error", err.Error())
		}
	}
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
