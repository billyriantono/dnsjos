-- SPEC §21: alerts raised by the panel's rules. One open row per (rule, subject); a row
-- resolves once its condition has been gone for a few minutes.
CREATE TABLE alerts (
    id                    bigserial PRIMARY KEY,
    rule                  text NOT NULL,
    subject               text NOT NULL DEFAULT '',      -- node/recursor/RPZ upstream id, build id, profile id; '' = fleet
    severity              text NOT NULL CHECK (severity IN ('warning', 'critical')),
    summary               text NOT NULL,
    started_at            timestamptz NOT NULL,
    last_seen_at          timestamptz NOT NULL,          -- last evaluation that found the condition
    resolved_at           timestamptz,
    notified_at           timestamptz,                   -- "firing" message sent
    resolved_notified_at  timestamptz                    -- "resolved" message sent (or skipped)
);
CREATE UNIQUE INDEX alerts_open_idx ON alerts (rule, subject) WHERE resolved_at IS NULL;
CREATE INDEX alerts_started_idx ON alerts (started_at DESC);
