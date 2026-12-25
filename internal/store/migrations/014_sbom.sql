-- A run preserves only the selected inventory, advisory and provenance fields.
-- Late arrivals remain inspectable without advancing either source.
CREATE TABLE IF NOT EXISTS sbom_updates (
    run_id TEXT PRIMARY KEY NOT NULL REFERENCES ingest_runs(id),
    scope TEXT NOT NULL,
    kind TEXT NOT NULL CHECK(kind IN ('sbom','feed')),
    version INTEGER NOT NULL CHECK(version >= 0),
    stale INTEGER NOT NULL CHECK(stale IN (0,1)),
    body_json TEXT NOT NULL CHECK(json_valid(body_json))
);
CREATE INDEX IF NOT EXISTS sbom_updates_current ON sbom_updates(scope,kind,stale);
CREATE INDEX IF NOT EXISTS sbom_updates_revision ON sbom_updates(scope,kind,version);
CREATE INDEX IF NOT EXISTS sbom_updates_history ON sbom_updates(scope);
CREATE TRIGGER IF NOT EXISTS sbom_updates_no_update BEFORE UPDATE ON sbom_updates
    BEGIN SELECT RAISE(ABORT,'SBOM updates are append-only'); END;
CREATE TRIGGER IF NOT EXISTS sbom_updates_no_delete BEFORE DELETE ON sbom_updates
    BEGIN SELECT RAISE(ABORT,'SBOM updates are append-only'); END;
