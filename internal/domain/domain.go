package domain

import (
	"context"
	"crypto/md5"
	"encoding/hex"
	"encoding/json"
	"net"
	"time"
)

func NodeID(subscriptionID, name string) string {
	sum := md5.Sum([]byte(subscriptionID + "\x00" + name))
	return "n_" + hex.EncodeToString(sum[:])
}

type NodeInfo struct {
	ID             string `json:"id"`
	Username       string `json:"username"`
	Name           string `json:"name"`
	Protocol       string `json:"protocol"`
	SubscriptionID string `json:"subscription_id"`
	Health         string `json:"health"`
	Enabled        bool   `json:"enabled"`
	// Detour is the target node's ID for chained nodes; it mirrors the stored
	// setting even when the chain is currently broken (target deleted or
	// disabled), so the UI can flag the broken link.
	Detour   string          `json:"detour,omitempty"`
	Outbound json.RawMessage `json:"outbound"`
	Latency  *LatencyResult  `json:"latency,omitempty"`
	IPCheck  *IPCheckResult  `json:"ip_check,omitempty"`
	Speed    *SpeedResult    `json:"speed,omitempty"`
}

type LatencyResult struct {
	CheckedAt    time.Time `json:"checked_at"`
	Milliseconds *int64    `json:"milliseconds"`
	Reused       bool      `json:"reused"`
	Warning      string    `json:"warning,omitempty"`
	Error        string    `json:"error,omitempty"`
}

type IPCheckResult struct {
	CheckedAt time.Time       `json:"checked_at"`
	Data      json.RawMessage `json:"data,omitempty"`
	Error     string          `json:"error,omitempty"`
}

// SpeedResult reports one download speed probe. Mbps and Seconds stay null
// (never omitted) when the check failed, mirroring LatencyResult.Milliseconds;
// Bytes is the count actually streamed before the cutoff or body end.
type SpeedResult struct {
	CheckedAt string `json:"checked_at"`
	Mbps      any    `json:"mbps"`
	Bytes     int64  `json:"bytes"`
	Seconds   any    `json:"seconds"`
	Error     string `json:"error,omitempty"`
}

type NodeList struct {
	Items      []NodeInfo `json:"items"`
	Generation uint64     `json:"generation"`
}

type SubscriptionInfo struct {
	ID              string               `json:"id"`
	Name            string               `json:"name"`
	URL             string               `json:"url"`
	RefreshInterval string               `json:"refresh_interval"`
	LastAttemptAt   *time.Time           `json:"last_attempt_at,omitempty"`
	LastSuccessAt   *time.Time           `json:"last_success_at,omitempty"`
	LastError       string               `json:"last_error,omitempty"`
	NodeCount       int                  `json:"node_count"`
	Stale           bool                 `json:"stale"`
	Traffic         *SubscriptionTraffic `json:"traffic,omitempty"`
}

type SubscriptionTraffic struct {
	UploadBytes   *uint64    `json:"upload_bytes,omitempty"`
	DownloadBytes *uint64    `json:"download_bytes,omitempty"`
	TotalBytes    *uint64    `json:"total_bytes,omitempty"`
	ExpiresAt     *time.Time `json:"expires_at,omitempty"`
}

func (t *SubscriptionTraffic) Clone() *SubscriptionTraffic {
	if t == nil {
		return nil
	}
	copy := *t
	for _, field := range []**uint64{&copy.UploadBytes, &copy.DownloadBytes, &copy.TotalBytes} {
		if *field != nil {
			value := **field
			*field = &value
		}
	}
	if t.ExpiresAt != nil {
		value := *t.ExpiresAt
		copy.ExpiresAt = &value
	}
	return &copy
}

type SubscriptionInput struct {
	Name            string `json:"name"`
	URL             string `json:"url"`
	RefreshInterval string `json:"refresh_interval,omitempty"`
}

type SubscriptionPatch struct {
	Name            *string `json:"name,omitempty"`
	URL             *string `json:"url,omitempty"`
	RefreshInterval *string `json:"refresh_interval,omitempty"`
}

type MutationResult struct {
	Subscription SubscriptionInfo `json:"subscription"`
	Generation   uint64           `json:"generation"`
	Warnings     []string         `json:"warnings,omitempty"`
}

// SubscriptionBatch reports a bulk refresh. Every requested subscription that
// existed when the batch reached it is listed with its state after the
// attempt; Errors carries one "id: message" entry per failed refresh and is
// omitted when every refresh succeeded. Warnings collects the per-subscription
// refresh hints (manual imports explain their no-op there) prefixed with the
// subscription name, and is omitted when empty.
type SubscriptionBatch struct {
	Subscriptions []SubscriptionInfo `json:"subscriptions"`
	Errors        []string           `json:"errors,omitempty"`
	Warnings      []string           `json:"warnings,omitempty"`
}

type Status struct {
	Version           string `json:"version"`
	UptimeSeconds     int64  `json:"uptime_seconds"`
	NodeCount         int    `json:"node_count"`
	SubscriptionCount int    `json:"subscription_count"`
	Generation        uint64 `json:"generation"`
	Ready             bool   `json:"ready"`
	Updating          bool   `json:"updating"`
}

// Lease pins a runtime generation until the SOCKS session has finished.
type Lease interface {
	DialContext(context.Context, string, string) (net.Conn, error)
	Close() error
}

type Error struct {
	Code    string
	Message string
}

func (e *Error) Error() string { return e.Message }
