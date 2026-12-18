-- Append-only trusted configuration intervals. Existing runs carry no implicit
-- target identity. No historical records are rewritten or attributed here.
CREATE TABLE IF NOT EXISTS connector_inventories (
 source TEXT NOT NULL, revision INTEGER NOT NULL CHECK (revision >= 0),
 valid_from TEXT NOT NULL, valid_until TEXT NOT NULL CHECK (valid_until > valid_from),
 state TEXT NOT NULL CHECK (state IN ('not_configured','known_empty','open','complete')),
 target_count INTEGER NOT NULL CHECK (target_count BETWEEN 0 AND 1000),
 PRIMARY KEY (source, revision)
);
CREATE INDEX IF NOT EXISTS connector_inventory_clock ON connector_inventories(source, valid_from, valid_until);
CREATE TABLE IF NOT EXISTS connector_targets (
 id INTEGER PRIMARY KEY, source TEXT NOT NULL, revision INTEGER NOT NULL,
 kind TEXT NOT NULL, subject TEXT NOT NULL, scope TEXT NOT NULL,
 UNIQUE (source, revision, kind, subject, scope),
 FOREIGN KEY (source, revision) REFERENCES connector_inventories(source, revision)
);
CREATE TABLE IF NOT EXISTS connector_target_evidence (
 run_id TEXT PRIMARY KEY NOT NULL REFERENCES ingest_runs(id),
 target_id INTEGER NOT NULL REFERENCES connector_targets(id),
 permission_denied INTEGER NOT NULL CHECK (permission_denied IN (0,1)),
 result_count INTEGER CHECK (result_count >= 0)
);
CREATE INDEX IF NOT EXISTS connector_evidence_target ON connector_target_evidence(target_id);
