package service

import (
	"context"
	"encoding/json"

	"onesocks/internal/domain"
	"onesocks/internal/probe"
	"onesocks/internal/store"
)

type nodeDiagnostics struct {
	latency *domain.LatencyResult
	ipCheck *domain.IPCheckResult
	speed   *domain.SpeedResult
	running map[string]bool
}

var _ probe.Runtime = (*Manager)(nil)

// Called with m.mu held when publishing a generation. Diagnostic state is
// keyed by node identity and persists across outbound changes.
func (m *Manager) reconcileDiagnostics(nodes []domain.NodeInfo) {
	next := make(map[string]*nodeDiagnostics, len(nodes))
	for _, node := range nodes {
		state := m.diagnostics[node.ID]
		if state == nil {
			state = &nodeDiagnostics{running: make(map[string]bool)}
		}
		next[node.ID] = state
	}
	m.diagnostics = next
}

// Called with m.mu held; return copies so callers cannot mutate cached results.
func (m *Manager) nodeInfo(node domain.NodeInfo) domain.NodeInfo {
	node.Outbound = append(json.RawMessage(nil), node.Outbound...)
	state := m.diagnostics[node.ID]
	if state == nil {
		return node
	}
	if state.latency != nil {
		result := *state.latency
		if result.Milliseconds != nil {
			value := *result.Milliseconds
			result.Milliseconds = &value
		}
		node.Latency = &result
	}
	if state.ipCheck != nil {
		result := *state.ipCheck
		result.Data = append(json.RawMessage(nil), result.Data...)
		node.IPCheck = &result
	}
	if state.speed != nil {
		result := *state.speed
		node.Speed = &result
	}
	return node
}

// Probe runs one node check through internal/probe, then persists and caches
// the verdict keyed by node identity.
func (m *Manager) Probe(ctx context.Context, id, kind string) (domain.NodeInfo, error) {
	if !probe.ValidKind(kind) {
		return domain.NodeInfo{}, coded("invalid_input", "unknown node probe type")
	}
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return domain.NodeInfo{}, coded("closed", "service closed")
	}
	state := m.diagnostics[id]
	if state == nil {
		m.mu.Unlock()
		return domain.NodeInfo{}, coded("not_found", "node not found")
	}
	if state.running[kind] {
		m.mu.Unlock()
		return domain.NodeInfo{}, coded("conflict", "this node probe is already running")
	}
	state.running[kind] = true
	target := m.ipCheckURL
	switch kind {
	case probe.KindLatency:
		target = m.latencyURL
	case probe.KindSpeed:
		target = m.speedURL
	}
	m.mu.Unlock()

	latency, ipCheck, speed, err := m.runProbe(ctx, id, kind, target)

	m.mu.Lock()
	defer m.mu.Unlock()
	delete(state.running, kind)
	if err != nil {
		return domain.NodeInfo{}, err
	}
	if m.diagnostics[id] == nil {
		return domain.NodeInfo{}, coded("not_found", "node was removed during the probe")
	}
	if err := m.store.RecordProbe(m.ctx, id, store.Diagnostics{Latency: latency, IPCheck: ipCheck, Speed: speed}); err != nil {
		return domain.NodeInfo{}, coded("storage_failed", "could not persist node probe: "+err.Error())
	}
	switch kind {
	case probe.KindLatency:
		state.latency = latency
	case probe.KindSpeed:
		state.speed = speed
	default:
		state.ipCheck = ipCheck
	}
	for _, node := range m.active.nodes {
		if node.ID == id {
			return m.nodeInfo(node), nil
		}
	}
	return domain.NodeInfo{}, coded("not_found", "node not found")
}

// runProbe ties the check to the service lifetime so closing the manager
// cancels in-flight probes even when the caller's context outlives it.
func (m *Manager) runProbe(ctx context.Context, id, kind, target string) (*domain.LatencyResult, *domain.IPCheckResult, *domain.SpeedResult, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(m.ctx, cancel)
	defer stop()
	return probe.Run(ctx, m, id, kind, target, m.probeTimeouts)
}

// AcquireNode pins the active runtime generation for one node. It implements
// probe.Runtime, letting the probe package dial nodes without importing this
// package.
func (m *Manager) AcquireNode(_ context.Context, id string) (domain.Lease, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.closed {
		return nil, coded("closed", "service closed")
	}
	return m.active.acquire(id)
}
