-- Database backups to R2 (SPEC §22): one row per attempt.
CREATE TABLE backups (
    id          bigserial PRIMARY KEY,
    started_at  timestamptz NOT NULL DEFAULT now(),
    finished_at timestamptz,
    status      text NOT NULL CHECK (status IN ('running', 'ok', 'failed')),
    trigger     text NOT NULL CHECK (trigger IN ('schedule', 'manual')),
    object_key  text NOT NULL DEFAULT '',
    size_bytes  bigint NOT NULL DEFAULT 0,
    sha256      text NOT NULL DEFAULT '',
    error       text NOT NULL DEFAULT ''
);
-- At most one backup runs at a time, across panel instances too.
CREATE UNIQUE INDEX backups_one_running ON backups ((true)) WHERE status = 'running';
CREATE INDEX backups_started_idx ON backups (started_at DESC);
