-- Unstamped Dependabot runs can represent either collection attempts or
-- internal projections. Do not assign a kind retrospectively. Stamped
-- attempts already have an entry in dependabot_attempt_scope.
CREATE TABLE IF NOT EXISTS dependabot_run_origins (
    ingest_run_id TEXT PRIMARY KEY NOT NULL REFERENCES ingest_runs(id) ON UPDATE CASCADE ON DELETE CASCADE,
    origin TEXT NOT NULL CHECK(origin IN ('attempt','internal'))
);

-- UTC date prefixes delimit whole days, including RFC3339Nano fractions.
CREATE INDEX IF NOT EXISTS observations_daily ON observations(source,observed_at,finding_id);
CREATE INDEX IF NOT EXISTS events_daily ON events(actor,timestamp)
 WHERE event_type IN ('finding.created','finding.source_status_changed');
-- Only offer the time index to queries constraining started_at. Connector
-- existence probes keep their existing ingest_runs_scope_lookup plan.
CREATE INDEX IF NOT EXISTS ingest_runs_daily ON ingest_runs(connector,started_at)
 WHERE started_at IS NOT NULL;
