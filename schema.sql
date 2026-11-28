PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS users (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    username        TEXT    NOT NULL UNIQUE COLLATE NOCASE,
    password_hash   TEXT    NOT NULL,
    role            TEXT    NOT NULL CHECK (role IN ('admin', 'operator', 'viewer')),
    is_active       INTEGER NOT NULL DEFAULT 1 CHECK (is_active IN (0, 1)),
    failed_attempts INTEGER NOT NULL DEFAULT 0,
    locked_until    TEXT,
    created_at      TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
);

CREATE TABLE IF NOT EXISTS assets (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    name        TEXT    NOT NULL UNIQUE COLLATE NOCASE,
    description TEXT    NOT NULL DEFAULT '',
    created_by  INTEGER NOT NULL REFERENCES users(id),
    created_at  TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
);

CREATE TABLE IF NOT EXISTS backups (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    public_id         TEXT    NOT NULL UNIQUE,          -- server-generated, used in URLs
    asset_id          INTEGER NOT NULL REFERENCES assets(id) ON DELETE RESTRICT,
    original_filename TEXT    NOT NULL,                 -- display only, never used as a path
    stored_filename   TEXT    NOT NULL UNIQUE,          -- server-generated name on disk
    size_bytes        INTEGER NOT NULL CHECK (size_bytes > 0),
    sha256            TEXT    NOT NULL CHECK (length(sha256) = 64),  -- baseline checksum
    source            TEXT    NOT NULL CHECK (source IN ('upload', 'register')),
    status            TEXT    NOT NULL DEFAULT 'registered',
    retention_days    INTEGER NOT NULL CHECK (retention_days BETWEEN 1 AND 3650),
    notes             TEXT    NOT NULL DEFAULT '',
    created_by        INTEGER NOT NULL REFERENCES users(id),
    created_at        TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
);
CREATE INDEX IF NOT EXISTS idx_backups_asset ON backups(asset_id);
CREATE INDEX IF NOT EXISTS idx_backups_created ON backups(created_at);

-- Append-only audit trail: triggers block any UPDATE or DELETE.
CREATE TABLE IF NOT EXISTS audit_log (
    id      INTEGER PRIMARY KEY AUTOINCREMENT,
    ts      TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    actor   TEXT NOT NULL,
    action  TEXT NOT NULL,
    target  TEXT,
    outcome TEXT NOT NULL CHECK (outcome IN ('success', 'failure', 'denied')),
    detail  TEXT,
    ip      TEXT
);
CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit_log
BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;
CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit_log
BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;


-- ---------------------------------------------------------------------------
-- Member 2: retention policies, asset assignments and saved verification runs
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS retention_policies (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    name           TEXT    NOT NULL UNIQUE COLLATE NOCASE,
    retention_days INTEGER NOT NULL CHECK (retention_days BETWEEN 1 AND 3650),
    description    TEXT    NOT NULL DEFAULT '',
    created_by     INTEGER NOT NULL REFERENCES users(id),
    created_at     TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
);

CREATE TABLE IF NOT EXISTS asset_policies (
    asset_id    INTEGER PRIMARY KEY REFERENCES assets(id) ON DELETE CASCADE,
    policy_id   INTEGER NOT NULL REFERENCES retention_policies(id) ON DELETE RESTRICT,
    assigned_by INTEGER NOT NULL REFERENCES users(id),
    assigned_at TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
);

-- One row per integrity verification. No foreign key to backups on purpose:
-- the history must survive deletion of the backup it describes. Append-only.
CREATE TABLE IF NOT EXISTS verification_runs (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    backup_public_id TEXT NOT NULL,
    status           TEXT NOT NULL CHECK (status IN ('verified', 'missing', 'corrupted')),
    expected_sha256  TEXT,
    actual_sha256    TEXT,
    reason           TEXT,
    verified_by      TEXT NOT NULL,
    verified_at      TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
);
CREATE INDEX IF NOT EXISTS idx_verification_runs_backup ON verification_runs(backup_public_id);

CREATE TRIGGER IF NOT EXISTS verification_runs_no_update BEFORE UPDATE ON verification_runs
BEGIN SELECT RAISE(ABORT, 'verification_runs is append-only'); END;
CREATE TRIGGER IF NOT EXISTS verification_runs_no_delete BEFORE DELETE ON verification_runs
BEGIN SELECT RAISE(ABORT, 'verification_runs is append-only'); END;
