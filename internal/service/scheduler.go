package service

import (
	"log/slog"
	"time"

	"onesocks/internal/store"
)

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

// refreshInterval resolves the effective refresh interval of a subscription:
// an unparseable interval falls back to the configured default, and zero (or
// negative) means "never schedule".
func (m *Manager) refreshInterval(sub store.Subscription) time.Duration {
	interval, err := time.ParseDuration(sub.RefreshInterval)
	if err != nil {
		return m.options.RefreshInterval
	}
	return interval
}

// nextDue returns the soonest refresh time across subscriptions and whether
// there is anything to schedule. A subscription never attempted (nil
// LastAttemptAt) is due immediately, matching refreshDue. Subscriptions whose
// interval resolves to zero (manual imports, or "0" set explicitly) never
// schedule a refresh.
func (m *Manager) nextDue(now time.Time) (time.Time, bool) {
	var due time.Time
	found := false
	for _, sub := range m.current().Subscriptions {
		interval := m.refreshInterval(sub)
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

// refreshDue refreshes every subscription whose interval has elapsed; a
// subscription never attempted is always due, matching nextDue. Failures are
// logged and do not stop the remaining subscriptions.
func (m *Manager) refreshDue(now time.Time) {
	for _, sub := range m.current().Subscriptions {
		interval := m.refreshInterval(sub)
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
