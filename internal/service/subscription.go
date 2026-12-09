package service

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"log/slog"
	"net/url"
	"strings"
	"time"

	"onesocks/internal/domain"
	"onesocks/internal/parser"
	"onesocks/internal/store"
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

// fetch runs the subscription's source and applies the result to sub,
// returning the source warnings for the caller to surface. Self-managed
// sources (manual imports, the WARP pool) answer with warnings only, and a
// refresh of those just refreshes the bookkeeping. Content is parsed here so a
// failed parse leaves the subscription untouched.
func (m *Manager) fetch(ctx context.Context, sub *store.Subscription) ([]string, error) {
	content, warnings, err := m.resolveSource(sub).fetch(ctx, sub)
	if err != nil {
		return nil, err
	}
	if content == nil {
		markRefreshed(sub, time.Now().UTC())
		return warnings, nil
	}
	result, err := parser.Parse(content)
	if err != nil {
		return nil, coded("parse_failed", parseFailureMessage(err.Error(), result.Warnings))
	}
	sub.Nodes = parser.UniqueNodes(result.Nodes)
	markRefreshed(sub, time.Now().UTC())
	return result.Warnings, nil
}

// markRefreshed records a completed refresh: the source answered, so the
// attempt succeeded and any previous error clears.
func markRefreshed(sub *store.Subscription, now time.Time) {
	sub.LastAttemptAt, sub.LastSuccessAt, sub.LastError = &now, &now, ""
}

// parseFailureMessage appends the parser warnings to the parse error the way
// every parse_failed reply reports them.
func parseFailureMessage(message string, warnings []string) string {
	if len(warnings) > 0 {
		message += "; " + strings.Join(warnings, "; ")
	}
	return message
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
