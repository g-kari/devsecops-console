-- Only normalized evidence and safe checkpoint metadata cross a restart.
CREATE TABLE IF NOT EXISTS aws_collection_state (
    target TEXT PRIMARY KEY,
    body_json TEXT NOT NULL CHECK(json_valid(body_json))
);
CREATE TABLE IF NOT EXISTS aws_event_receipts (
    event_key TEXT PRIMARY KEY,
    digest TEXT NOT NULL,
    run_id TEXT NOT NULL UNIQUE REFERENCES ingest_runs(id)
);
CREATE TABLE IF NOT EXISTS aws_finding_heads (
    source TEXT NOT NULL,
    native_key TEXT NOT NULL,
    body_json TEXT NOT NULL CHECK(json_valid(body_json)),
    PRIMARY KEY(source, native_key)
);
