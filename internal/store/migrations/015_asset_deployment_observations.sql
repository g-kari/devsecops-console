-- These are metadata observations, not findings or deployment actions.
-- Full configured destination identity prevents cross-environment joins.
CREATE TABLE IF NOT EXISTS asset_deployment_observations (
    asset_id TEXT NOT NULL REFERENCES assets(id),
    repository TEXT NOT NULL,
    environment TEXT NOT NULL,
    provider TEXT NOT NULL,
    account TEXT NOT NULL,
    target TEXT NOT NULL,
    body_json TEXT NOT NULL CHECK(json_valid(body_json)),
    PRIMARY KEY (asset_id, repository, environment, provider, account, target)
);
