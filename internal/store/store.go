package store

import (
	"context"
	"database/sql"
	_ "embed"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	_ "modernc.org/sqlite"

	"onesocks/internal/domain"
	"onesocks/internal/parser"
)

const Filename = "onesocks.db"

//go:embed schema.sql
var schema string

type Subscription struct {
	ID              string
	Name            string
	URL             string
	RefreshInterval string
	Nodes           []parser.NodeSpec
	LastAttemptAt   *time.Time
	LastSuccessAt   *time.Time
	LastError       string
	Traffic         *domain.SubscriptionTraffic
}

type State struct {
	Generation    uint64
	Subscriptions []Subscription
}

type Diagnostics struct {
	Latency *domain.LatencyResult
	IPCheck *domain.IPCheckResult
	Speed   *domain.SpeedResult
}

type Store struct {
	db *sql.DB
}

func Open(path string) (*Store, error) {
	path, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	if err := f.Chmod(0600); err != nil {
		_ = f.Close()
		return nil, err
	}
	if err := f.Close(); err != nil {
		return nil, err
	}
	u := url.URL{Scheme: "file", Path: path}
	query := u.Query()
	for _, pragma := range []string{"busy_timeout(5000)", "journal_mode(WAL)", "foreign_keys(1)", "synchronous(FULL)"} {
		query.Add("_pragma", pragma)
	}
	u.RawQuery = query.Encode()
	db, err := sql.Open("sqlite", u.String())
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	s := &Store{db: db}
	if err := s.initialize(); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("initialize SQLite: %w", err)
	}
	return s, nil
}

func (s *Store) initialize() error {
	var version int
	if err := s.db.QueryRow("PRAGMA user_version").Scan(&version); err != nil {
		return err
	}
	switch version {
	case 7:
		return nil
	case 0, 2, 3, 4, 5, 6:
	default:
		return fmt.Errorf("unsupported database schema version: %d", version)
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	statement := schema
	if version != 0 {
		statement = ""
		if version == 2 {
			statement = `ALTER TABLE nodes ADD COLUMN latency_json TEXT;
				ALTER TABLE nodes ADD COLUMN ip_check_json TEXT;`
		}
		// Version 4 already carries the traffic column; only older layouts
		// need it before the node settings table is appended below.
		if version == 2 || version == 3 {
			statement += `ALTER TABLE subscriptions ADD COLUMN traffic_json TEXT;`
		}
		if version == 5 {
			// Version 5 already has the node settings table; the detour
			// column is the only addition.
			statement += `ALTER TABLE node_settings ADD COLUMN detour_id TEXT;`
		} else if version < 5 {
			statement += `
				CREATE TABLE IF NOT EXISTS node_settings (
					node_id   TEXT PRIMARY KEY NOT NULL,
					enabled   INTEGER NOT NULL DEFAULT 1,
					detour_id TEXT
				);`
		}
		// Every layout before version 7 lacks the speed column; v6 needs
		// only this addition.
		statement += `ALTER TABLE nodes ADD COLUMN speed_json TEXT;`
	}
	statement += `
		PRAGMA user_version = 7;`
	if _, err := tx.Exec(statement); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) Load(ctx context.Context) (State, error) {
	state := State{Subscriptions: []Subscription{}}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return state, err
	}
	defer tx.Rollback()
	if err := tx.QueryRowContext(ctx, "SELECT generation FROM app_state WHERE id = 1").Scan(&state.Generation); err != nil {
		return state, err
	}
	rows, err := tx.QueryContext(ctx, `SELECT s.id, s.name, s.url, s.refresh_interval,
		s.last_attempt_at, s.last_success_at, s.last_error, s.traffic_json, n.name, n.outbound_json
		FROM subscriptions s LEFT JOIN nodes n ON n.subscription_id = s.id
		ORDER BY s.rowid, n.name`)
	if err != nil {
		return state, err
	}
	defer rows.Close()
	for rows.Next() {
		var sub Subscription
		var attempt, success, traffic, nodeName sql.NullString
		var outbound []byte
		if err := rows.Scan(&sub.ID, &sub.Name, &sub.URL, &sub.RefreshInterval, &attempt, &success, &sub.LastError, &traffic, &nodeName, &outbound); err != nil {
			return state, err
		}
		if len(state.Subscriptions) == 0 || state.Subscriptions[len(state.Subscriptions)-1].ID != sub.ID {
			if sub.LastAttemptAt, err = parseTime(attempt); err != nil {
				return state, err
			}
			if sub.LastSuccessAt, err = parseTime(success); err != nil {
				return state, err
			}
			if traffic.Valid {
				if err := json.Unmarshal([]byte(traffic.String), &sub.Traffic); err != nil {
					return state, fmt.Errorf("decode traffic for subscription %s: %w", sub.ID, err)
				}
			}
			state.Subscriptions = append(state.Subscriptions, sub)
		}
		if nodeName.Valid {
			sub := &state.Subscriptions[len(state.Subscriptions)-1]
			sub.Nodes = append(sub.Nodes, parser.NodeSpec{Name: nodeName.String, Outbound: outbound})
		}
	}
	if err := rows.Err(); err != nil {
		return state, err
	}
	return state, tx.Commit()
}

func (s *Store) Put(ctx context.Context, generation uint64, sub Subscription) error {
	var traffic any
	if sub.Traffic != nil {
		data, err := json.Marshal(sub.Traffic)
		if err != nil {
			return err
		}
		traffic = string(data)
	}
	return s.write(ctx, generation, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO subscriptions
			(id, name, url, refresh_interval, last_attempt_at, last_success_at, last_error, traffic_json)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(id) DO UPDATE SET name = excluded.name, url = excluded.url,
			refresh_interval = excluded.refresh_interval, last_attempt_at = excluded.last_attempt_at,
			last_success_at = excluded.last_success_at, last_error = excluded.last_error,
			traffic_json = excluded.traffic_json`,
			sub.ID, sub.Name, sub.URL, sub.RefreshInterval, formatTime(sub.LastAttemptAt), formatTime(sub.LastSuccessAt), sub.LastError, traffic)
		if err != nil {
			return err
		}
		return putNodes(ctx, tx, sub.ID, sub.Nodes)
	})
}

func putNodes(ctx context.Context, tx *sql.Tx, subscriptionID string, nodes []parser.NodeSpec) error {
	stmt, err := tx.PrepareContext(ctx, `INSERT INTO nodes (id, subscription_id, name, outbound_json) VALUES (?, ?, ?, ?)
		ON CONFLICT(subscription_id, name) DO UPDATE SET outbound_json = excluded.outbound_json`)
	if err != nil {
		return err
	}
	defer stmt.Close()
	// Probe results are keyed by node identity and intentionally survive
	// outbound changes: providers rotate entry servers while exits stay put,
	// and re-proving every node after each refresh is too costly.
	kept := parser.UniqueNodes(nodes)
	for _, node := range kept {
		if _, err := stmt.ExecContext(ctx, domain.NodeID(subscriptionID, node.Name), subscriptionID, node.Name, string(node.Outbound)); err != nil {
			return err
		}
	}
	rows, err := tx.QueryContext(ctx, "SELECT name FROM nodes WHERE subscription_id = ?", subscriptionID)
	if err != nil {
		return err
	}
	stored := make(map[string]bool)
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			_ = rows.Close()
			return err
		}
		stored[name] = true
	}
	err = rows.Err()
	_ = rows.Close()
	if err != nil {
		return err
	}
	for _, node := range kept {
		delete(stored, node.Name)
	}
	for name := range stored {
		if _, err := tx.ExecContext(ctx, "DELETE FROM nodes WHERE subscription_id = ? AND name = ?", subscriptionID, name); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) LoadDiagnostics(ctx context.Context) (map[string]Diagnostics, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT id, latency_json, ip_check_json, speed_json FROM nodes WHERE latency_json IS NOT NULL OR ip_check_json IS NOT NULL OR speed_json IS NOT NULL")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	results := make(map[string]Diagnostics)
	for rows.Next() {
		var id string
		var latency, ipCheck, speed sql.NullString
		if err := rows.Scan(&id, &latency, &ipCheck, &speed); err != nil {
			return nil, err
		}
		var result Diagnostics
		if latency.Valid {
			if err := json.Unmarshal([]byte(latency.String), &result.Latency); err != nil {
				return nil, fmt.Errorf("decode latency for node %s: %w", id, err)
			}
		}
		if ipCheck.Valid {
			if err := json.Unmarshal([]byte(ipCheck.String), &result.IPCheck); err != nil {
				return nil, fmt.Errorf("decode IP check for node %s: %w", id, err)
			}
		}
		if speed.Valid {
			if err := json.Unmarshal([]byte(speed.String), &result.Speed); err != nil {
				return nil, fmt.Errorf("decode speed for node %s: %w", id, err)
			}
		}
		results[id] = result
	}
	return results, rows.Err()
}

// RecordProbe updates the supplied result for a node. Results are keyed by
// node identity, written regardless of outbound changes; a missing node row
// makes the update a no-op.
func (s *Store) RecordProbe(ctx context.Context, id string, result Diagnostics) error {
	var latency, ipCheck, speed any
	if result.Latency != nil {
		data, err := json.Marshal(result.Latency)
		if err != nil {
			return err
		}
		latency = string(data)
	}
	if result.IPCheck != nil {
		data, err := json.Marshal(result.IPCheck)
		if err != nil {
			return err
		}
		ipCheck = string(data)
	}
	if result.Speed != nil {
		data, err := json.Marshal(result.Speed)
		if err != nil {
			return err
		}
		speed = string(data)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `UPDATE nodes SET
		latency_json = COALESCE(?, latency_json), ip_check_json = COALESCE(?, ip_check_json),
		speed_json = COALESCE(?, speed_json)
		WHERE id = ?`, latency, ipCheck, speed, id); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) Delete(ctx context.Context, generation uint64, id string) error {
	return s.write(ctx, generation, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, "DELETE FROM subscriptions WHERE id = ?", id)
		return err
	})
}

// SetNodesEnabled stores the enable flag for the supplied node IDs in the
// node_settings side table, which subscription refreshes never rewrite. The
// upsert is idempotent and blind: unknown IDs persist harmlessly and become
// meaningful again if a node with that identity reappears. Blank IDs are
// skipped and the returned count covers the IDs that were written.
func (s *Store) SetNodesEnabled(ctx context.Context, generation uint64, ids []string, enabled bool) (int, error) {
	var updated int
	err := s.write(ctx, generation, func(tx *sql.Tx) error {
		stmt, err := tx.PrepareContext(ctx, `INSERT INTO node_settings (node_id, enabled) VALUES (?, ?)
			ON CONFLICT(node_id) DO UPDATE SET enabled = excluded.enabled`)
		if err != nil {
			return err
		}
		defer stmt.Close()
		for _, id := range ids {
			if strings.TrimSpace(id) == "" {
				continue
			}
			if _, err := stmt.ExecContext(ctx, id, enabled); err != nil {
				return err
			}
			updated++
		}
		return nil
	})
	return updated, err
}

// DisabledNodeIDs returns the set of node IDs whose enable flag is off. IDs
// missing from the table are enabled by default.
func (s *Store) DisabledNodeIDs(ctx context.Context) (map[string]bool, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT node_id FROM node_settings WHERE enabled = 0")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	disabled := make(map[string]bool)
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		disabled[id] = true
	}
	return disabled, rows.Err()
}

// SetNodesDetour stores the chained-proxy target for the supplied node IDs in
// the node_settings side table, which subscription refreshes never rewrite.
// An empty target clears the setting (NULL). The upsert is idempotent and
// blind like SetNodesEnabled, and it never touches the enable column: rows
// created here carry the enabled default, existing rows keep their flag.
// Blank IDs are skipped and the returned count covers the IDs that were
// written.
func (s *Store) SetNodesDetour(ctx context.Context, generation uint64, ids []string, target string) (int, error) {
	var updated int
	err := s.write(ctx, generation, func(tx *sql.Tx) error {
		stmt, err := tx.PrepareContext(ctx, `INSERT INTO node_settings (node_id, enabled, detour_id) VALUES (?, 1, ?)
			ON CONFLICT(node_id) DO UPDATE SET detour_id = excluded.detour_id`)
		if err != nil {
			return err
		}
		defer stmt.Close()
		var detour any
		if strings.TrimSpace(target) != "" {
			detour = target
		}
		for _, id := range ids {
			if strings.TrimSpace(id) == "" {
				continue
			}
			if _, err := stmt.ExecContext(ctx, id, detour); err != nil {
				return err
			}
			updated++
		}
		return nil
	})
	return updated, err
}

// DetourMap returns the stored node ID → target node ID chains. Rows without
// a detour are skipped.
func (s *Store) DetourMap(ctx context.Context) (map[string]string, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT node_id, detour_id FROM node_settings WHERE detour_id IS NOT NULL AND detour_id != ''")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	detours := make(map[string]string)
	for rows.Next() {
		var id, target string
		if err := rows.Scan(&id, &target); err != nil {
			return nil, err
		}
		detours[id] = target
	}
	return detours, rows.Err()
}

func (s *Store) write(ctx context.Context, generation uint64, change func(*sql.Tx) error) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := change(tx); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, "UPDATE app_state SET generation = ? WHERE id = 1", generation); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) RecordFailure(ctx context.Context, id string, at time.Time, message string) error {
	_, err := s.db.ExecContext(ctx, "UPDATE subscriptions SET last_attempt_at = ?, last_error = ? WHERE id = ?", formatTime(&at), message, id)
	return err
}

func (s *Store) Close() error { return s.db.Close() }

func formatTime(t *time.Time) any {
	if t == nil {
		return nil
	}
	return t.UTC().Format(time.RFC3339Nano)
}

func parseTime(value sql.NullString) (*time.Time, error) {
	if !value.Valid {
		return nil, nil
	}
	t, err := time.Parse(time.RFC3339Nano, value.String)
	if err != nil {
		return nil, err
	}
	return &t, nil
}
