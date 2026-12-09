-- Per-attempt request metadata, not a configuration activation timeline.
-- No migration-time backfill: old attempts retain unknown request scope.
CREATE TABLE IF NOT EXISTS dependabot_attempt_scope (
    ingest_run_id TEXT PRIMARY KEY NOT NULL REFERENCES ingest_runs(id) ON DELETE CASCADE,
    fingerprint TEXT NOT NULL CHECK(length(fingerprint) = 64 AND fingerprint NOT GLOB '*[^0-9a-f]*')
);
