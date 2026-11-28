-- Store application timestamps as integer Unix microseconds, like the OAuth
-- tables. These columns held text written by the SQLite driver from
-- time.Time.String(), e.g. "2026-11-28 15:03:56.85878 +0100 CET m=+0.0095",
-- or "YYYY-MM-DD HH:MM:SS" from SQLite's datetime(). Text compared as strings
-- breaks across UTC offsets, and other drivers cannot produce the same format.
-- The conversion keeps the wall time, the offset and up to microsecond
-- precision; rows whose expiry cannot be parsed are dropped.

CREATE TABLE pending_enrollments_new (
    id TEXT PRIMARY KEY NOT NULL,
    user_id TEXT NOT NULL,
    enrollment_key TEXT NOT NULL UNIQUE,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL
);
INSERT INTO pending_enrollments_new (id, user_id, enrollment_key, created_at, expires_at)
SELECT id, user_id, enrollment_key, created_us, expires_us FROM (
    SELECT id, user_id, enrollment_key,
        COALESCE(CASE WHEN created_at IS NULL THEN NULL WHEN typeof(created_at) = 'integer' THEN created_at WHEN length(created_at) = 19 THEN unixepoch(created_at) * 1000000 ELSE unixepoch(substr(created_at, 1, 19) || substr(substr(created_at, 20 + instr(substr(created_at, 20), ' '), 5), 1, 3) || ':' || substr(substr(created_at, 20 + instr(substr(created_at, 20), ' '), 5), 4, 2)) * 1000000 + CAST(substr((CASE WHEN substr(created_at, 20, 1) = '.' THEN substr(created_at, 21, instr(substr(created_at, 20), ' ') - 2) ELSE '' END) || '000000', 1, 6) AS INTEGER) END, 0) AS created_us,
        CASE WHEN expires_at IS NULL THEN NULL WHEN typeof(expires_at) = 'integer' THEN expires_at WHEN length(expires_at) = 19 THEN unixepoch(expires_at) * 1000000 ELSE unixepoch(substr(expires_at, 1, 19) || substr(substr(expires_at, 20 + instr(substr(expires_at, 20), ' '), 5), 1, 3) || ':' || substr(substr(expires_at, 20 + instr(substr(expires_at, 20), ' '), 5), 4, 2)) * 1000000 + CAST(substr((CASE WHEN substr(expires_at, 20, 1) = '.' THEN substr(expires_at, 21, instr(substr(expires_at, 20), ' ') - 2) ELSE '' END) || '000000', 1, 6) AS INTEGER) END AS expires_us
    FROM pending_enrollments
) WHERE expires_us IS NOT NULL;
DROP TABLE pending_enrollments;
ALTER TABLE pending_enrollments_new RENAME TO pending_enrollments;
CREATE INDEX idx_pending_enrollments_user_id ON pending_enrollments (user_id);
CREATE INDEX idx_pending_enrollments_expires_at ON pending_enrollments (expires_at);

CREATE TABLE dynamic_clients_new (
    id TEXT PRIMARY KEY NOT NULL,
    active BOOLEAN NOT NULL,
    expires_at INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    client_secret TEXT NOT NULL,
    registration_blob JSON NOT NULL
);
INSERT INTO dynamic_clients_new (id, active, expires_at, created_at, client_secret, registration_blob)
SELECT id, active, expires_us, created_us, client_secret, registration_blob FROM (
    SELECT id, active, client_secret, registration_blob,
        CASE WHEN expires_at IS NULL THEN NULL WHEN typeof(expires_at) = 'integer' THEN expires_at WHEN length(expires_at) = 19 THEN unixepoch(expires_at) * 1000000 ELSE unixepoch(substr(expires_at, 1, 19) || substr(substr(expires_at, 20 + instr(substr(expires_at, 20), ' '), 5), 1, 3) || ':' || substr(substr(expires_at, 20 + instr(substr(expires_at, 20), ' '), 5), 4, 2)) * 1000000 + CAST(substr((CASE WHEN substr(expires_at, 20, 1) = '.' THEN substr(expires_at, 21, instr(substr(expires_at, 20), ' ') - 2) ELSE '' END) || '000000', 1, 6) AS INTEGER) END AS expires_us,
        COALESCE(CASE WHEN created_at IS NULL THEN NULL WHEN typeof(created_at) = 'integer' THEN created_at WHEN length(created_at) = 19 THEN unixepoch(created_at) * 1000000 ELSE unixepoch(substr(created_at, 1, 19) || substr(substr(created_at, 20 + instr(substr(created_at, 20), ' '), 5), 1, 3) || ':' || substr(substr(created_at, 20 + instr(substr(created_at, 20), ' '), 5), 4, 2)) * 1000000 + CAST(substr((CASE WHEN substr(created_at, 20, 1) = '.' THEN substr(created_at, 21, instr(substr(created_at, 20), ' ') - 2) ELSE '' END) || '000000', 1, 6) AS INTEGER) END, 0) AS created_us
    FROM dynamic_clients
) WHERE expires_us IS NOT NULL;
DROP TABLE dynamic_clients;
ALTER TABLE dynamic_clients_new RENAME TO dynamic_clients;
CREATE INDEX idx_dynamic_clients_expires_at ON dynamic_clients (expires_at);
CREATE INDEX idx_dynamic_clients_created_at ON dynamic_clients (created_at);

CREATE TABLE dpop_replay_new (
    proof_key BLOB PRIMARY KEY NOT NULL,
    until INTEGER NOT NULL
);
INSERT INTO dpop_replay_new (proof_key, until)
SELECT proof_key, until_us FROM (
    SELECT proof_key, CASE WHEN until IS NULL THEN NULL WHEN typeof(until) = 'integer' THEN until WHEN length(until) = 19 THEN unixepoch(until) * 1000000 ELSE unixepoch(substr(until, 1, 19) || substr(substr(until, 20 + instr(substr(until, 20), ' '), 5), 1, 3) || ':' || substr(substr(until, 20 + instr(substr(until, 20), ' '), 5), 4, 2)) * 1000000 + CAST(substr((CASE WHEN substr(until, 20, 1) = '.' THEN substr(until, 21, instr(substr(until, 20), ' ') - 2) ELSE '' END) || '000000', 1, 6) AS INTEGER) END AS until_us FROM dpop_replay
) WHERE until_us IS NOT NULL;
DROP TABLE dpop_replay;
ALTER TABLE dpop_replay_new RENAME TO dpop_replay;
CREATE INDEX idx_dpop_replay_until ON dpop_replay (until);
