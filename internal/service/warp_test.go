package service

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"onesocks/internal/domain"
	"onesocks/internal/engine"
	"onesocks/internal/warp"
)

func TestRegisterWARPExtendsTheManagedPool(t *testing.T) {
	enrollments := 0
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		enrollments++
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"d` + strings.Repeat("x", enrollments) + `","config":{"client_id":"pI5O","interface":{"addresses":{"v4":"172.16.0.2","v6":"2606:4700:110::` + string(rune('a'+enrollments)) + `"}},"peers":[{"public_key":"bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="}]}}`))
	}))
	t.Cleanup(api.Close)
	m, err := New(context.Background(), Options{
		DataDir: t.TempDir(), FetchTimeout: time.Second, RefreshInterval: time.Hour, DrainTimeout: time.Second,
		Factory:    func(context.Context, []engine.Node) (engine.Engine, error) { return &probeEngine{}, nil },
		WARPAPIURL: api.URL,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })

	result, err := m.RegisterWARP(context.Background(), 2, "")
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	if result.Subscription.NodeCount != 2 {
		t.Fatalf("unexpected result: %+v", result.Subscription)
	}
	sub := result.Subscription
	if sub.URL != warp.PoolURL || sub.Name != "WARP" {
		t.Fatalf("pool subscription mislabeled: %+v", sub)
	}

	// A second call extends the same pool instead of replacing it.
	extended, err := m.RegisterWARP(context.Background(), 1, "")
	if err != nil || extended.Subscription.NodeCount != 3 {
		t.Fatalf("extend: %v count=%d", err, extended.Subscription.NodeCount)
	}
	if enrollments != 3 {
		t.Fatalf("enrollments=%d want 3", enrollments)
	}

	// Node names are stable across extensions so stored diagnostics survive.
	nodes := m.Nodes(sub.ID)
	if len(nodes.Items) != 3 || nodes.Items[0].Name != "WARP-warp-1" {
		t.Fatalf("unexpected pool nodes: %+v", nodes.Items)
	}

	// Refreshing a managed pool keeps its nodes and explains itself.
	refreshed, err := m.Refresh(context.Background(), sub.ID)
	if err != nil || refreshed.Subscription.NodeCount != 3 {
		t.Fatalf("refresh: %v count=%d", err, refreshed.Subscription.NodeCount)
	}
	found := false
	for _, warning := range refreshed.Warnings {
		found = found || strings.Contains(warning, "register endpoint")
	}
	if !found {
		t.Fatalf("refresh warnings missing the pool notice: %v", refreshed.Warnings)
	}
	if _, err := m.RegisterWARP(context.Background(), 0, ""); err == nil {
		t.Fatal("a zero count was accepted")
	}
	if _, err := m.RegisterWARP(context.Background(), warp.MaxPerCall+1, ""); err == nil {
		t.Fatal("an oversized count was accepted")
	}
}

func TestRegisterWARPDerivesAFreeNameWhenTheDefaultIsTaken(t *testing.T) {
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"dx","config":{"client_id":"pI5O","interface":{"addresses":{"v4":"172.16.0.2","v6":"2606:4700:110::a"}},"peers":[{"public_key":"bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="}]}}`))
	}))
	t.Cleanup(api.Close)
	m, err := New(context.Background(), Options{
		DataDir: t.TempDir(), FetchTimeout: time.Second, RefreshInterval: time.Hour, DrainTimeout: time.Second,
		Factory:    func(context.Context, []engine.Node) (engine.Engine, error) { return &probeEngine{}, nil },
		WARPAPIURL: api.URL,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	// An unrelated subscription already owns the default name.
	subServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ss://YWVzLTEyOC1nY206cHc@example.org:443#placeholder"))
	}))
	t.Cleanup(subServer.Close)
	if _, err := m.Create(context.Background(), domain.SubscriptionInput{Name: "WARP", URL: subServer.URL, RefreshInterval: "1h"}); err != nil {
		t.Fatal(err)
	}
	result, err := m.RegisterWARP(context.Background(), 1, "")
	if err != nil {
		t.Fatalf("registration failed on a name collision: %v", err)
	}
	if result.Subscription.Name != "WARP-2" {
		t.Fatalf("pool subscription named %q, want WARP-2", result.Subscription.Name)
	}
}
