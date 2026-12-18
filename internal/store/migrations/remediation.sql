-- Opt-in offline ledger. Ordinary startup and existing finding/event readers
-- do not require this schema.
CREATE TABLE IF NOT EXISTS remediation_revisions (
    action_id TEXT NOT NULL,
    revision INTEGER NOT NULL CHECK (revision > 0),
    event_id TEXT NOT NULL UNIQUE REFERENCES events(id),
    target_key TEXT NOT NULL,
    scan_id TEXT UNIQUE,
    body_json TEXT NOT NULL CHECK (json_valid(body_json)),
    PRIMARY KEY (action_id, revision)
);
CREATE INDEX IF NOT EXISTS remediation_by_target ON remediation_revisions(target_key, action_id, revision);
CREATE INDEX IF NOT EXISTS remediation_by_member ON remediation_revisions(
    json_extract(body_json,'$.Preview.Draft.CaseID'),
    json_extract(body_json,'$.Preview.Draft.FindingID'),
    action_id,revision
);
CREATE TRIGGER IF NOT EXISTS remediation_no_update BEFORE UPDATE ON remediation_revisions
BEGIN SELECT RAISE(ABORT, 'remediation history is append-only'); END;
CREATE TRIGGER IF NOT EXISTS remediation_no_delete BEFORE DELETE ON remediation_revisions
BEGIN SELECT RAISE(ABORT, 'remediation history is append-only'); END;
