package store

import (
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/model"
)

// FindingAssignment is the earliest open investigation for this finding and
// asset. OwnerGroup is a rank within this filtered result, never an owner ID.
type FindingAssignment struct {
	CaseID     string
	Due        time.Time
	OwnerGroup int
}

type scheduledFinding struct {
	Finding    model.Finding
	Assignment FindingAssignment
}

// Never project free text from case revisions. Use the same private sort key
// for equal owners, but number the groups only after applying the view scope.
const scheduledFindingSQL = `SELECT json_object('Finding', json(f.body_json),
	'Assignment', json_object('CaseID', c.case_id, 'Due', c.due,
	'OwnerGroup', CASE WHEN c.owner IS NOT NULL THEN
	dense_rank() OVER (ORDER BY c.owner IS NULL,c.owner) END))`

// Cases are append-only. Select the latest revision before excluding closed
// cases, then pick one whole case per member, even beyond the detail's 20 rows.
// Due is written as UTC RFC3339Nano. Pad the fraction before comparing.
const assignmentJoin = `
 LEFT JOIN (
	WITH open_cases AS (
		SELECT m.finding_id,m.asset_id,m.case_id,json_extract(r.body_json,'$.owner') AS owner,
			json_extract(r.body_json,'$.due') AS due
		FROM investigation_members m JOIN investigation_revisions r ON r.case_id=m.case_id
		AND r.revision=(SELECT max(revision) FROM investigation_revisions WHERE case_id=m.case_id)
		WHERE json_extract(r.body_json,'$.status') IN ('new','triaged','in_progress')
		AND ` + currentInvestigationMemberSQL + `
	), deadlines AS (
		SELECT *, substr(due,1,19) || substr(replace(substr(due,21),'Z','') || '000000000',1,9) AS due_key
		FROM open_cases
	)
	SELECT *, row_number() OVER (PARTITION BY finding_id,asset_id ORDER BY due_key,case_id) AS pos
	FROM deadlines
 ) c ON c.finding_id=f.id AND c.asset_id=f.asset_id AND c.pos=1`

// Keep page membership identical for the queue, saved views and action links.
func findingOrderSQL(view string) (join, order string) {
	order = securityTimeDescending("f.last_seen") + ", f.id ASC LIMIT ? OFFSET ?"
	if view != "" {
		join = assignmentJoin
		order = "c.due_key IS NULL, c.due_key, " + order
		if view == "owner" {
			order = "c.owner IS NULL, c.owner, " + order
		}
	}
	return join, " ORDER BY " + order
}
