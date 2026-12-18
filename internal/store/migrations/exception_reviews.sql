-- Installed only by the synthetic review fixture, never by Store.migrate.
CREATE TABLE exception_reviews (
    finding_id TEXT NOT NULL,
    revision INTEGER NOT NULL CHECK(revision>0),
    case_id TEXT NOT NULL,
    decision_id TEXT NOT NULL UNIQUE REFERENCES events(id),
    body_json TEXT NOT NULL CHECK(json_valid(body_json)),
    PRIMARY KEY(finding_id,revision),
    FOREIGN KEY(case_id,finding_id) REFERENCES investigation_members(case_id,finding_id)
);
CREATE TRIGGER exception_reviews_no_update BEFORE UPDATE ON exception_reviews
BEGIN SELECT RAISE(ABORT,'exception reviews are append-only'); END;
CREATE TRIGGER exception_reviews_no_delete BEFORE DELETE ON exception_reviews
BEGIN SELECT RAISE(ABORT,'exception reviews are append-only'); END;

-- Observations retain status but not severity. Remember the first material
-- change to each pending/approved binding, including a transient A -> B -> A.
-- The projection is already updated here. Ignore backfilled observations.
CREATE TABLE exception_changes (
    decision_id TEXT PRIMARY KEY REFERENCES exception_reviews(decision_id),
    observation_id TEXT NOT NULL REFERENCES observations(id),
    cause TEXT NOT NULL
);
CREATE TRIGGER exception_changes_no_update BEFORE UPDATE ON exception_changes
BEGIN SELECT RAISE(ABORT,'exception changes are append-only'); END;
CREATE TRIGGER exception_changes_no_delete BEFORE DELETE ON exception_changes
BEGIN SELECT RAISE(ABORT,'exception changes are append-only'); END;

CREATE TRIGGER exception_watch AFTER INSERT ON observations
BEGIN
    INSERT INTO exception_changes(decision_id,observation_id,cause)
    SELECT r.decision_id,NEW.id,
        CASE
          WHEN f.source_status<>'active' THEN f.source_status
          WHEN f.severity<>json_extract(r.body_json,'$.Target.Severity') THEN 'severity_changed'
          ELSE 'target_changed'
        END
    FROM exception_reviews r JOIN findings f ON f.id=r.finding_id
    JOIN ingest_runs i ON i.id=NEW.ingest_run_id
    WHERE r.finding_id=NEW.finding_id
      AND r.revision=(SELECT max(revision) FROM exception_reviews WHERE finding_id=NEW.finding_id)
      AND json_extract(r.body_json,'$.Action') IN ('request','approve')
      AND NEW.observed_at=f.last_seen AND NEW.fingerprint=f.fingerprint
      AND (f.source_status<>'active'
        OR f.severity<>json_extract(r.body_json,'$.Target.Severity')
        OR f.canonical_key<>json_extract(r.body_json,'$.Target.CanonicalKey')
        OR NEW.source<>json_extract(r.body_json,'$.Target.Source')
        OR NEW.source_finding_id<>json_extract(r.body_json,'$.Target.NativeID')
        OR coalesce(json_extract(i.body_json,'$.trivy_ci.repository'),'')<>json_extract(r.body_json,'$.Target.CIRepository')
        OR coalesce(json_extract(i.body_json,'$.trivy_ci.target'),'')<>json_extract(r.body_json,'$.Target.CITarget'))
    ON CONFLICT(decision_id) DO NOTHING;
END;
