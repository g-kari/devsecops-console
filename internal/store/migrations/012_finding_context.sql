-- Operator entries are separate from source evidence and approval decisions.
-- Each write gets a fresh revision, even after deleting and reusing a name.
CREATE TABLE IF NOT EXISTS finding_contexts (
    revision INTEGER PRIMARY KEY AUTOINCREMENT,
    finding_id TEXT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    asset_id TEXT NOT NULL REFERENCES assets(id),
    environment TEXT NOT NULL CHECK(length(environment) BETWEEN 1 AND 64),
    deployed_version TEXT NOT NULL CHECK(length(deployed_version) <= 128),
    exposure TEXT NOT NULL CHECK(exposure IN ('', 'public', 'internal', 'private')),
    UNIQUE(finding_id, environment)
);
CREATE INDEX IF NOT EXISTS finding_contexts_by_asset
    ON finding_contexts(asset_id, environment);
