package service

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"strings"
	"time"

	"onesocks/internal/domain"
	"onesocks/internal/parser"
	"onesocks/internal/store"
)

// manualURLPrefix marks subscriptions whose nodes came from pasted content.
// They have no fetch source: the URL only carries a unique identifier so the
// conflict check keeps working, refreshes answer with an explanatory warning,
// and the scheduler skips them because their refresh interval is "0".
const manualURLPrefix = "manual:"

// ManualNoRefreshWarning is returned when a manual import is refreshed.
const ManualNoRefreshWarning = "手动导入的订阅不会自动刷新，内容只在导入时解析"

// defaultImportBase names subscriptions imported without an explicit name.
// The timestamp keeps repeated imports distinguishable; a counter-free hex
// suffix resolves the same-second collision the way "subscription-xxxx" does.
const defaultImportBase = "手动导入"

// ImportContent parses pasted provider content (node links, proxy lists,
// Clash YAML, sing-box JSON, base64, …) and stores it as a subscription with
// no fetch source. Content that yields zero nodes fails without creating
// anything; partial parses succeed and carry the parser warnings back to the
// caller alongside the created subscription.
func (m *Manager) ImportContent(ctx context.Context, name, content string) (domain.MutationResult, error) {
	parsed, err := parser.Parse([]byte(content))
	if err != nil || len(parsed.Nodes) == 0 {
		message := "subscription is empty"
		if err != nil {
			message = err.Error()
		}
		if len(parsed.Warnings) > 0 {
			message += "; " + strings.Join(parsed.Warnings, "; ")
		}
		return domain.MutationResult{}, coded("parse_failed", message)
	}
	var id [10]byte
	if _, err := rand.Read(id[:]); err != nil {
		return domain.MutationResult{}, coded("storage_failed", "could not allocate subscription ID")
	}
	idHex := hex.EncodeToString(id[:])
	now := time.Now().UTC()
	if strings.TrimSpace(name) == "" {
		name = defaultImportName(m.current(), idHex, now)
	}
	sub := store.Subscription{
		ID:              "s_" + idHex,
		Name:            name,
		URL:             manualURLPrefix + idHex,
		RefreshInterval: "0",
		Nodes:           parser.UniqueNodes(parsed.Nodes),
		LastAttemptAt:   &now,
		LastSuccessAt:   &now,
	}
	if err := m.begin(ctx); err != nil {
		return domain.MutationResult{}, err
	}
	defer m.end()
	s := m.current()
	if err := checkConflict(s, sub); err != nil {
		return domain.MutationResult{}, err
	}
	s.Subscriptions = append(s.Subscriptions, sub)
	if err = m.commit(ctx, s, sub.ID); err != nil {
		return domain.MutationResult{}, err
	}
	return domain.MutationResult{Subscription: info(sub), Generation: s.Generation + 1, Warnings: parsed.Warnings}, nil
}

// defaultImportName builds "手动导入-<timestamp>" and appends a short hex
// suffix only when that name is already taken, so two imports in the same
// second cannot collide.
func defaultImportName(s store.State, idHex string, now time.Time) string {
	base := defaultImportBase + "-" + now.Format("20060102150405")
	for _, sub := range s.Subscriptions {
		if sub.Name == base {
			return base + "-" + idHex[:4]
		}
	}
	return base
}
