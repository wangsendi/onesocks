package service

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"onesocks/internal/domain"
	"onesocks/internal/engine"
	"onesocks/internal/probe"
	"onesocks/internal/store"
)

type Options struct {
	DataDir             string
	FetchTimeout        time.Duration
	ProbeLatencyTimeout time.Duration
	ProbeIPTimeout      time.Duration
	ProbeSpeedTimeout   time.Duration
	ProbeLatencyURL     string
	ProbeIPURL          string
	ProbeSpeedURL       string
	RefreshInterval     time.Duration
	DrainTimeout        time.Duration
	OutboundInterface   string
	Factory             engine.Factory
	Version             string
	// WARPAPIURL overrides the Cloudflare enrollment endpoint; empty uses the
	// public default (tests point it at a stub server).
	WARPAPIURL string
}

type Manager struct {
	mu            sync.RWMutex
	updates       chan struct{}
	refreshWake   chan struct{}
	state         store.State
	active        *generation
	disabled      map[string]bool
	detour        map[string]string
	diagnostics   map[string]*nodeDiagnostics
	latencyURL    string
	probeTimeouts probe.Timeouts
	ipCheckURL    string
	speedURL      string
	generations   map[*generation]struct{}
	closed        bool
	updating      atomic.Bool
	options       Options
	store         *store.Store
	client        *http.Client
	started       time.Time
	ctx           context.Context
	cancel        context.CancelFunc
	background    sync.WaitGroup
	closeOnce     sync.Once
	closeErr      error
}

func New(ctx context.Context, options Options) (_ *Manager, err error) {
	if options.Factory == nil {
		return nil, errors.New("missing engine factory")
	}
	if options.FetchTimeout <= 0 || options.DrainTimeout <= 0 || options.RefreshInterval <= 0 {
		return nil, errors.New("invalid service limits")
	}
	database, err := store.Open(filepath.Join(options.DataDir, store.Filename))
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	defer func() {
		if err != nil {
			cancel()
			_ = database.Close()
		}
	}()
	probeTimeouts := probe.DefaultTimeouts()
	if options.ProbeLatencyTimeout > 0 {
		probeTimeouts.Latency = options.ProbeLatencyTimeout
	}
	if options.ProbeIPTimeout > 0 {
		probeTimeouts.IPCheck = options.ProbeIPTimeout
	}
	if options.ProbeSpeedTimeout > 0 {
		probeTimeouts.Speed = options.ProbeSpeedTimeout
	}
	latencyURL, ipCheckURL, speedURL := options.ProbeLatencyURL, options.ProbeIPURL, options.ProbeSpeedURL
	if latencyURL == "" {
		latencyURL = probe.DefaultLatencyURL
	}
	if ipCheckURL == "" {
		ipCheckURL = probe.DefaultIPCheckURL
	}
	if speedURL == "" {
		speedURL = probe.DefaultSpeedURL
	}
	m := &Manager{options: options, store: database, started: time.Now(), ctx: ctx, cancel: cancel, updates: make(chan struct{}, 1), refreshWake: make(chan struct{}, 1), generations: make(map[*generation]struct{}), latencyURL: latencyURL, ipCheckURL: ipCheckURL, speedURL: speedURL, probeTimeouts: probeTimeouts}
	m.state, err = database.Load(ctx)
	if err != nil {
		return nil, err
	}
	if m.disabled, err = database.DisabledNodeIDs(ctx); err != nil {
		return nil, fmt.Errorf("restore node settings: %w", err)
	}
	if m.detour, err = database.DetourMap(ctx); err != nil {
		return nil, fmt.Errorf("restore node detours: %w", err)
	}
	diagnostics, err := database.LoadDiagnostics(ctx)
	if err != nil {
		return nil, fmt.Errorf("restore node diagnostics: %w", err)
	}
	transport := newSubscriptionTransport(options)
	m.client = &http.Client{Transport: transport}
	g, err := m.build(m.state)
	if err != nil {
		return nil, fmt.Errorf("restore runtime failed: %w", err)
	}
	m.active = g
	m.reconcileDiagnostics(g.nodes)
	for id, result := range diagnostics {
		if state := m.diagnostics[id]; state != nil {
			state.latency, state.ipCheck, state.speed = result.Latency, result.IPCheck, result.Speed
		}
	}
	m.track(g)
	return m, nil
}

// track is called before a generation is published, under the update lock.
func (m *Manager) track(g *generation) {
	m.generations[g] = struct{}{}
	g.onClose = func() {
		m.mu.Lock()
		delete(m.generations, g)
		m.mu.Unlock()
	}
}

func coded(code, message string) error { return &domain.Error{Code: code, Message: message} }

func (m *Manager) begin(ctx context.Context) error {
	select {
	case m.updates <- struct{}{}:
	case <-ctx.Done():
		return coded("canceled", "request canceled")
	case <-m.ctx.Done():
		return coded("closed", "service closed")
	}
	m.mu.RLock()
	closed := m.closed
	m.mu.RUnlock()
	if closed {
		<-m.updates
		return coded("closed", "service closed")
	}
	m.updating.Store(true)
	return nil
}
func (m *Manager) end() { m.updating.Store(false); <-m.updates }

func (m *Manager) current() store.State {
	m.mu.RLock()
	defer m.mu.RUnlock()
	s := m.state
	s.Subscriptions = slices.Clone(s.Subscriptions)
	return s
}

func find(s store.State, id string) int {
	return slices.IndexFunc(s.Subscriptions, func(sub store.Subscription) bool { return sub.ID == id })
}

// cleanIDs trims the supplied IDs, drops blanks and collapses duplicates so
// batch operations ignore malformed entries and process each ID once.
func cleanIDs(ids []string) []string {
	cleaned := make([]string, 0, len(ids))
	seen := make(map[string]bool, len(ids))
	for _, id := range ids {
		id = strings.TrimSpace(id)
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		cleaned = append(cleaned, id)
	}
	return cleaned
}

func (m *Manager) commit(ctx context.Context, s store.State, changedID string) error {
	if ctx.Err() != nil || m.ctx.Err() != nil {
		return coded("canceled", "request canceled")
	}
	g, err := m.build(s)
	if err != nil {
		return coded("engine_failed", "could not construct subscription outbounds: "+err.Error())
	}
	if ctx.Err() != nil || m.ctx.Err() != nil {
		g.close()
		return coded("canceled", "request canceled")
	}
	s.Generation++
	if i := find(s, changedID); i >= 0 {
		err = m.store.Put(ctx, s.Generation, s.Subscriptions[i])
	} else {
		err = m.store.Delete(ctx, s.Generation, changedID)
	}
	if err != nil {
		g.close()
		return coded("storage_failed", "could not persist subscription state: "+err.Error())
	}
	m.publish(s, g)
	return nil
}

// publish swaps in a freshly built generation and retires the previous one.
// Callers must run between begin and end so only one candidate is built at a
// time; a candidate that failed to persist is closed by the caller instead.
func (m *Manager) publish(s store.State, g *generation) {
	m.mu.Lock()
	old := m.active
	m.track(g)
	m.reconcileDiagnostics(g.nodes)
	m.active = g
	m.state = s
	m.mu.Unlock()
	m.wakeScheduler()
	old.retire(m.options.DrainTimeout)
}

func (m *Manager) build(s store.State) (*generation, error) {
	ctx, cancel := context.WithCancel(m.ctx)
	g := &generation{ctx: ctx, cancel: cancel, aliases: map[string]string{}, connections: map[*trackedConn]struct{}{}, done: make(chan struct{}), nodes: []domain.NodeInfo{}}
	nodes := []engine.Node{}
	alias := func(name, id string) {
		if name == "" || len(name) > 255 {
			return
		}
		if old, ok := g.aliases[name]; ok && old != id {
			g.aliases[name] = ""
		} else if !ok {
			g.aliases[name] = id
		}
	}
	// Detour targets must resolve inside the same build: the pre-pass collects
	// the node IDs this build actually dials with (present and enabled).
	runtime := make(map[string]bool)
	for _, sub := range s.Subscriptions {
		for _, spec := range sub.Nodes {
			if id := domain.NodeID(sub.ID, spec.Name); !m.disabled[id] {
				runtime[id] = true
			}
		}
	}
	for _, sub := range s.Subscriptions {
		for _, spec := range sub.Nodes {
			var outbound struct {
				Type string `json:"type"`
			}
			if err := json.Unmarshal(spec.Outbound, &outbound); err != nil {
				cancel()
				return nil, err
			}
			id := domain.NodeID(sub.ID, spec.Name)
			name := sub.Name + "-" + spec.Name
			config := spec.Outbound
			// Chained nodes dial through their target's engine tag; a target
			// that dropped out of this build silently skips the chain.
			if target := m.runtimeDetour(id, runtime); target != "" {
				chained, err := withDetour(config, target)
				if err != nil {
					cancel()
					return nil, err
				}
				config = chained
			}
			// Disabled nodes stay listed with Enabled=false but leave the
			// runtime: they are absent from the engine and their usernames
			// stop resolving.
			if !m.disabled[id] {
				alias(name, id)
				nodes = append(nodes, engine.Node{ID: id, Outbound: config})
			}
			// Detour reports the stored setting even when the chain is
			// currently broken, so the UI can flag the broken link.
			g.nodes = append(g.nodes, domain.NodeInfo{ID: id, Username: id, Name: name, Protocol: outbound.Type, SubscriptionID: sub.ID, Health: "unknown", Enabled: !m.disabled[id], Detour: m.detour[id], Outbound: spec.Outbound})
		}
	}
	// Machine IDs take precedence over display aliases, but only for nodes the
	// runtime can actually dial.
	for _, node := range g.nodes {
		if node.Enabled {
			g.aliases[node.ID] = node.ID
		}
	}
	slices.SortFunc(g.nodes, func(a, b domain.NodeInfo) int { return cmp.Compare(a.Name, b.Name) })
	if len(nodes) > 0 {
		var err error
		g.engine, err = m.options.Factory(ctx, nodes)
		if err != nil {
			cancel()
			return nil, err
		}
	}
	return g, nil
}

// runtimeDetour resolves the detour a node actually dials through in this
// build: the stored target must itself be enabled here, and a settings cycle
// (impossible through SetNodesDetour, possible through direct database edits)
// defensively breaks the chain instead of building a looping runtime.
func (m *Manager) runtimeDetour(id string, runtime map[string]bool) string {
	target := m.detour[id]
	if target == "" || !runtime[target] {
		return ""
	}
	for step, seen := m.detour[target], 1; step != "" && seen <= len(m.detour); step, seen = m.detour[step], seen+1 {
		if step == id {
			return ""
		}
	}
	return target
}

// withDetour rewrites an outbound JSON to dial through the target node's
// engine tag; sing-box resolves detour tags natively.
func withDetour(outbound json.RawMessage, target string) (json.RawMessage, error) {
	var obj map[string]any
	if err := json.Unmarshal(outbound, &obj); err != nil {
		return nil, err
	}
	obj["detour"] = target
	data, err := json.Marshal(obj)
	if err != nil {
		return nil, err
	}
	return json.RawMessage(data), nil
}

func (m *Manager) Acquire(username string) (domain.Lease, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.closed {
		return nil, coded("closed", "service closed")
	}
	id, ok := m.active.aliases[username]
	if !ok || id == "" {
		return nil, coded("not_found", "unknown or ambiguous node username")
	}
	return m.active.acquire(id)
}

func (m *Manager) Nodes(subscriptionID string) domain.NodeList {
	m.mu.RLock()
	defer m.mu.RUnlock()
	list := domain.NodeList{Items: []domain.NodeInfo{}, Generation: m.state.Generation}
	for _, n := range m.active.nodes {
		if subscriptionID == "" || n.SubscriptionID == subscriptionID {
			list.Items = append(list.Items, m.nodeInfo(n))
		}
	}
	return list
}

// SetNodesEnabled enables or disables the supplied nodes. Disabled nodes stay
// visible in listings with Enabled=false, but the rebuilt runtime excludes
// them, so their usernames stop resolving new SOCKS sessions while sessions
// that already hold a lease keep working. Blank IDs are ignored, duplicates
// collapse, and unknown IDs are persisted harmlessly, so the returned count is
// the number of IDs processed rather than the number of known nodes matched.
func (m *Manager) SetNodesEnabled(ctx context.Context, ids []string, enabled bool) (int, error) {
	cleaned := cleanIDs(ids)
	if len(cleaned) == 0 {
		return 0, nil
	}
	if err := m.begin(ctx); err != nil {
		return 0, err
	}
	defer m.end()
	s := m.current()
	next := make(map[string]bool, len(m.disabled)+len(cleaned))
	for id := range m.disabled {
		next[id] = true
	}
	for _, id := range cleaned {
		if enabled {
			delete(next, id)
		} else {
			next[id] = true
		}
	}
	previous := m.disabled
	m.disabled = next
	g, err := m.build(s)
	if err != nil {
		m.disabled = previous
		return 0, coded("engine_failed", "could not construct subscription outbounds: "+err.Error())
	}
	if ctx.Err() != nil || m.ctx.Err() != nil {
		g.close()
		m.disabled = previous
		return 0, coded("canceled", "request canceled")
	}
	s.Generation++
	updated, err := m.store.SetNodesEnabled(ctx, s.Generation, cleaned, enabled)
	if err != nil {
		g.close()
		m.disabled = previous
		return 0, coded("storage_failed", "could not persist node settings: "+err.Error())
	}
	m.publish(s, g)
	return updated, nil
}

// SetNodesDetour chains the supplied nodes through the target node, or clears
// the chain when target is empty. The target must be a known, enabled node in
// the current listing; applying the change must not create a detour loop
// through the stored settings. Unknown targets report invalid_input, disabled
// targets target_disabled, cycles cycle_detected. Like the enable flag, the
// detour is stored per node identity and survives subscription refreshes and
// restarts; a build whose target is missing or disabled silently skips the
// chain while the listing keeps reporting the stored value as Detour.
func (m *Manager) SetNodesDetour(ctx context.Context, ids []string, target string) (int, error) {
	cleaned := cleanIDs(ids)
	if len(cleaned) == 0 {
		return 0, nil
	}
	if err := m.begin(ctx); err != nil {
		return 0, err
	}
	defer m.end()
	target = strings.TrimSpace(target)
	if target != "" {
		var known, enabled bool
		for _, node := range m.Nodes("").Items {
			if node.ID == target {
				known, enabled = true, node.Enabled
				break
			}
		}
		switch {
		case !known:
			return 0, coded("invalid_input", "detour target is not a known node")
		case !enabled:
			return 0, coded("target_disabled", "detour target is disabled")
		}
		if err := m.detourCycle(cleaned, target); err != nil {
			return 0, err
		}
	}
	s := m.current()
	next := make(map[string]string, len(m.detour)+len(cleaned))
	for id, chained := range m.detour {
		next[id] = chained
	}
	for _, id := range cleaned {
		if target == "" {
			delete(next, id)
		} else {
			next[id] = target
		}
	}
	previous := m.detour
	m.detour = next
	g, err := m.build(s)
	if err != nil {
		m.detour = previous
		return 0, coded("engine_failed", "could not construct subscription outbounds: "+err.Error())
	}
	if ctx.Err() != nil || m.ctx.Err() != nil {
		g.close()
		m.detour = previous
		return 0, coded("canceled", "request canceled")
	}
	s.Generation++
	updated, err := m.store.SetNodesDetour(ctx, s.Generation, cleaned, target)
	if err != nil {
		g.close()
		m.detour = previous
		return 0, coded("storage_failed", "could not persist node settings: "+err.Error())
	}
	m.publish(s, g)
	return updated, nil
}

// detourCycle rejects a change that would loop the stored settings graph:
// walking the existing detour map from the target must never reach one of the
// IDs being set (the target itself included, which is a self-loop).
func (m *Manager) detourCycle(ids []string, target string) error {
	for step, seen := target, 0; step != "" && seen <= len(m.detour); step, seen = m.detour[step], seen+1 {
		if slices.Contains(ids, step) {
			return coded("cycle_detected", "detour would chain nodes in a loop")
		}
	}
	return nil
}

func (m *Manager) Status() domain.Status {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return domain.Status{Version: m.options.Version, UptimeSeconds: int64(time.Since(m.started).Seconds()), NodeCount: len(m.active.nodes), SubscriptionCount: len(m.state.Subscriptions), Generation: m.state.Generation, Ready: !m.closed && len(m.active.nodes) > 0, Updating: m.updating.Load()}
}

func (m *Manager) Close() error {
	m.closeOnce.Do(func() {
		m.mu.Lock()
		m.closed = true
		m.mu.Unlock()
		m.cancel()
		m.updates <- struct{}{}
		m.mu.Lock()
		generations := make([]*generation, 0, len(m.generations))
		for g := range m.generations {
			generations = append(generations, g)
		}
		m.mu.Unlock()
		<-m.updates
		m.background.Wait()
		m.client.CloseIdleConnections()
		for _, g := range generations {
			g.retire(m.options.DrainTimeout)
		}
		for _, g := range generations {
			<-g.done
		}
		m.closeErr = m.store.Close()
	})
	return m.closeErr
}
