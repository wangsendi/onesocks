CREATE TABLE app_state (
    id          INTEGER PRIMARY KEY,
    generation  INTEGER NOT NULL DEFAULT 0
);

INSERT INTO app_state (id, generation) VALUES (1, 0);

CREATE TABLE subscriptions (
    id                TEXT PRIMARY KEY NOT NULL,
    name              TEXT NOT NULL UNIQUE,
    url               TEXT NOT NULL UNIQUE,
    refresh_interval  TEXT NOT NULL,
    last_attempt_at   TEXT,
    last_success_at   TEXT,
    last_error        TEXT NOT NULL DEFAULT '',
    traffic_json      TEXT
);

CREATE TABLE nodes (
    id               TEXT PRIMARY KEY NOT NULL,
    subscription_id  TEXT NOT NULL REFERENCES subscriptions(id) ON DELETE CASCADE,
    name             TEXT NOT NULL,
    outbound_json    TEXT NOT NULL,
    latency_json     TEXT,
    ip_check_json    TEXT,
    speed_json       TEXT,
    UNIQUE (subscription_id, name)
);

-- Enable flags and detour targets live beside the nodes table instead of in
-- it: every subscription refresh rebuilds the node rows, while these settings
-- must survive them.
CREATE TABLE node_settings (
    node_id   TEXT PRIMARY KEY NOT NULL,
    enabled   INTEGER NOT NULL DEFAULT 1,
    detour_id TEXT
);

PRAGMA user_version = 7;
