-- Append one complete snapshot per decision. There are no writes to findings.
CREATE TABLE IF NOT EXISTS investigation_revisions (
  case_id TEXT NOT NULL,
  revision INTEGER NOT NULL CHECK (revision > 0),
  body_json TEXT NOT NULL CHECK (json_valid(body_json)),
  PRIMARY KEY (case_id, revision)
);

CREATE TABLE IF NOT EXISTS investigation_members (
  case_id TEXT NOT NULL,
  first_revision INTEGER NOT NULL DEFAULT 1 CHECK (first_revision = 1),
  finding_id TEXT NOT NULL REFERENCES findings(id),
  asset_id TEXT NOT NULL REFERENCES assets(id),
  PRIMARY KEY (case_id, finding_id),
  FOREIGN KEY (case_id, first_revision) REFERENCES investigation_revisions(case_id, revision)
);

CREATE INDEX IF NOT EXISTS investigation_by_finding ON investigation_members(finding_id, case_id);

CREATE TRIGGER IF NOT EXISTS investigation_revision_no_update BEFORE UPDATE ON investigation_revisions
BEGIN SELECT RAISE(ABORT, 'investigation history is append-only'); END;
CREATE TRIGGER IF NOT EXISTS investigation_revision_no_delete BEFORE DELETE ON investigation_revisions
BEGIN SELECT RAISE(ABORT, 'investigation history is append-only'); END;
CREATE TRIGGER IF NOT EXISTS investigation_member_no_update BEFORE UPDATE ON investigation_members
BEGIN SELECT RAISE(ABORT, 'investigation scope is fixed'); END;
CREATE TRIGGER IF NOT EXISTS investigation_member_no_delete BEFORE DELETE ON investigation_members
BEGIN SELECT RAISE(ABORT, 'investigation scope is fixed'); END;
