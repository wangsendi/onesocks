package probe

import (
	"context"
	"time"

	"onesocks/internal/domain"
)

// Probe kinds accepted by Run and the management API routes.
const (
	KindLatency = "latency"
	KindIPCheck = "ip-check"
)

// Default probe targets used when the caller does not override them.
const (
	DefaultLatencyURL = "https://cp.cloudflare.com/generate_204"
	DefaultIPCheckURL = "https://iplogs.com/v1/check"
)

// Probe timeouts. The IP check dials through the node's own tunnel, so a
// dead or silent node holds a batch worker for the full window; 15s covers
// live tunnels (TLS + POST through one proxy hop) while failing dead ones
// roughly three times faster than the previous 40s budget.
const (
	DefaultLatencyTimeout = 5 * time.Second
	DefaultIPCheckTimeout = 15 * time.Second
)

// Timeouts carries the per-kind probe budgets; DefaultTimeouts matches the
// package defaults.
type Timeouts struct {
	Latency time.Duration
	IPCheck time.Duration
}

func DefaultTimeouts() Timeouts {
	return Timeouts{Latency: DefaultLatencyTimeout, IPCheck: DefaultIPCheckTimeout}
}

// ValidKind reports whether kind names a supported probe.
func ValidKind(kind string) bool {
	return kind == KindLatency || kind == KindIPCheck
}

// Runtime is the node dialing capability a probe needs: pin the runtime for
// one node so the check travels through that node's selected outbound.
// service.Manager implements it over its active generation, and the returned
// lease is released before Run finishes.
type Runtime interface {
	AcquireNode(ctx context.Context, nodeID string) (domain.Lease, error)
}

// Checker runs the check for a single node ID.
type Checker func(ctx context.Context, id string) (domain.NodeInfo, error)

// Result is one finished batch probe. Err reports a probe that never produced
// a verdict (unknown node, concurrent probe, canceled batch); failures that
// still reached the network are node data on Node instead.
type Result struct {
	ID   string
	Node *domain.NodeInfo
	Err  error
}
