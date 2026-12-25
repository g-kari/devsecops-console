-- Explicit, administrator-configured metadata targets, not discovered targets.
-- Disabled bindings are retained as tombstones. A replacement receives a new
-- global revision; a stale form cannot address a different asset/environment.
CREATE TABLE IF NOT EXISTS asset_cloudflare_deployment_bindings (
    revision INTEGER PRIMARY KEY AUTOINCREMENT,
    asset_id TEXT NOT NULL REFERENCES assets(id),
    repository TEXT NOT NULL,
    environment TEXT NOT NULL,
    account TEXT NOT NULL,
    target TEXT NOT NULL,
    worker_tag TEXT NOT NULL,
    enabled INTEGER NOT NULL CHECK(enabled IN (0,1)),
    configured_at TEXT NOT NULL,
    UNIQUE (asset_id, environment)
);
