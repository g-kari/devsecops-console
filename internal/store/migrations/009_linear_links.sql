-- An empty identifier means the issue UUID is reserved but no receipt has
-- been verified. A restart must not turn this into a new creation attempt.
CREATE TABLE IF NOT EXISTS linear_links (
 finding_id TEXT NOT NULL REFERENCES findings(id),
 team_id TEXT NOT NULL,
 team_key TEXT NOT NULL,
 issue_id TEXT NOT NULL,
 identifier TEXT NOT NULL DEFAULT '',
 issue_url TEXT NOT NULL DEFAULT '',
 state_name TEXT NOT NULL DEFAULT '',
 recorded_at TEXT NOT NULL,
 revision INTEGER NOT NULL DEFAULT 1,
 PRIMARY KEY(finding_id, team_id),
 CHECK ((identifier='' AND issue_url='' AND state_name='') OR
        (identifier<>'' AND issue_url<>'' AND state_name<>''))
);
