-- Member 3: corruption simulation, restoration testing and RPO/RTO objectives.
-- Kept in its own file so the shared schema.sql is untouched.
-- Backups are referenced by their public_id (no foreign key) on purpose: history must
-- survive a backup being deleted, and must never block Member 1's delete flow.

CREATE TABLE IF NOT EXISTS simulation_runs (
    id                 INTEGER PRIMARY KEY AUTOINCREMENT,
    public_id          TEXT    NOT NULL UNIQUE,
    backup_public_id   TEXT    NOT NULL,
    backup_filename    TEXT    NOT NULL,
    kind               TEXT    NOT NULL CHECK (kind IN (
                           'bit_flip', 'truncate', 'ransomware_encrypt', 'delete_file',
                           'unauthorized_delete')),
    scenario           TEXT,                              -- unauthorized_delete only
    status             TEXT    NOT NULL CHECK (status IN (
                           'active', 'reverted', 'blocked', 'allowed', 'failed')),
    sha256_before      TEXT,
    sha256_after       TEXT,
    vault_filename     TEXT,                              -- protected copy of the original
    detail             TEXT    NOT NULL DEFAULT '',
    created_by         TEXT    NOT NULL,
    created_at         TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    reverted_by        TEXT,
    reverted_at        TEXT
);
CREATE INDEX IF NOT EXISTS idx_sim_backup ON simulation_runs(backup_public_id);

CREATE TABLE IF NOT EXISTS restore_tests (
    id                 INTEGER PRIMARY KEY AUTOINCREMENT,
    public_id          TEXT    NOT NULL UNIQUE,
    backup_public_id   TEXT    NOT NULL,
    backup_filename    TEXT    NOT NULL,
    backup_created_at  TEXT    NOT NULL,                  -- snapshot, used for RPO
    asset_id           INTEGER NOT NULL,
    asset_name         TEXT    NOT NULL,
    expected_sha256    TEXT    NOT NULL,
    actual_sha256      TEXT,
    expected_size      INTEGER NOT NULL,
    actual_size        INTEGER,
    hash_match         INTEGER NOT NULL DEFAULT 0 CHECK (hash_match IN (0, 1)),
    size_match         INTEGER NOT NULL DEFAULT 0 CHECK (size_match IN (0, 1)),
    structure_check    TEXT    NOT NULL CHECK (structure_check IN (
                           'ok', 'failed', 'not_applicable', 'skipped')),
    structure_detail   TEXT    NOT NULL DEFAULT '',
    records_found      INTEGER,
    outcome            TEXT    NOT NULL CHECK (outcome IN ('passed', 'failed')),
    reason             TEXT    NOT NULL DEFAULT '',
    duration_ms        INTEGER NOT NULL CHECK (duration_ms >= 0),
    started_at         TEXT    NOT NULL,
    finished_at        TEXT    NOT NULL,
    created_by         TEXT    NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_restore_backup ON restore_tests(backup_public_id);
CREATE INDEX IF NOT EXISTS idx_restore_asset ON restore_tests(asset_id);

CREATE TABLE IF NOT EXISTS recovery_objectives (
    asset_id     INTEGER PRIMARY KEY REFERENCES assets(id) ON DELETE CASCADE,
    rpo_minutes  INTEGER NOT NULL CHECK (rpo_minutes BETWEEN 1 AND 525600),
    rto_minutes  INTEGER NOT NULL CHECK (rto_minutes BETWEEN 1 AND 525600),
    updated_by   TEXT    NOT NULL,
    updated_at   TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
);
