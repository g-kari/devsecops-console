-- Each private decision is also its own durable, workspace-wide receipt.
-- Shared events carry the hashed actor, decision ID and UTC timestamp.
CREATE TABLE IF NOT EXISTS finding_triage_revisions (
 finding_id TEXT NOT NULL REFERENCES findings(id),
 asset_id TEXT NOT NULL REFERENCES assets(id),
 revision INTEGER NOT NULL CHECK(revision > 0),
 decision_id TEXT NOT NULL UNIQUE REFERENCES events(id),
 command_id TEXT NOT NULL UNIQUE,
 fingerprint BLOB NOT NULL CHECK(length(fingerprint) = 32),
 previous_status TEXT NOT NULL,
 status TEXT NOT NULL CHECK(status IN ('triaged','in_progress','risk_accepted','closed')),
 owner TEXT NOT NULL CHECK(owner <> ''),
 reason TEXT NOT NULL CHECK(reason <> ''),
 evidence_ref TEXT NOT NULL,
 exception_id TEXT NOT NULL,
 exception_start TEXT NOT NULL,
 exception_end TEXT NOT NULL,
 CHECK((status='closed') = (evidence_ref<>'')),
 CHECK((status='risk_accepted') = (exception_id<>'')),
 CHECK((status='risk_accepted') = (exception_start<>'')),
 CHECK((status='risk_accepted') = (exception_end<>'')),
 PRIMARY KEY(finding_id,revision)
);
CREATE TRIGGER IF NOT EXISTS finding_triage_no_update BEFORE UPDATE ON finding_triage_revisions
BEGIN SELECT RAISE(ABORT,'triage history is append-only'); END;
CREATE TRIGGER IF NOT EXISTS finding_triage_no_delete BEFORE DELETE ON finding_triage_revisions
BEGIN SELECT RAISE(ABORT,'triage history is append-only'); END;
