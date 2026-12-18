package store

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
)

// SavedTask is the position of a task in the console's savedTasks list.
// Zero means no task filter. Never persist these presentation indexes.
type SavedTask int

const (
	AllTasks SavedTask = iota
	CheckFix
	CheckVersion
	CheckScope
	CheckDecision
	CheckResolution
	CheckSuppression
	CheckSource
)

// QuerySavedFindings filters before counting and paging. Only the selected
// page is decoded and enriched, including when task and environment are set.
func (s *Store) QuerySavedFindings(ctx context.Context, q FindingQuery, environment string, task SavedTask) (FindingPage, error) {
	if environment == "" && task == AllTasks {
		return s.QueryFindingsPage(ctx, q)
	}
	if err := validateFindingQuery(q); err != nil {
		return FindingPage{}, fmt.Errorf("validate saved search: %w", err)
	}
	if !validSecurityQueryText(environment, 256) || task < AllTasks || task > CheckSource {
		return FindingPage{}, fmt.Errorf("invalid search refinement")
	}
	if err := s.lockSummaryRead(ctx); err != nil {
		return FindingPage{}, fmt.Errorf("wait for search: %w", err)
	}
	defer s.mu.RUnlock()
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return FindingPage{}, fmt.Errorf("begin search: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	where, args := findingQuerySQL(q)
	var clauses []string
	if where != "" {
		clauses = append(clauses, strings.TrimPrefix(where, " WHERE "))
	}
	if environment != "" {
		clauses = append(clauses, "(a.environment=? OR EXISTS (SELECT 1 FROM finding_contexts c WHERE c.finding_id=f.id AND c.asset_id=a.id AND c.environment=?))")
		args = append(args, environment, environment)
	}
	if task != AllTasks {
		clauses = append(clauses, `(CASE
			WHEN f.source_status='resolved' THEN ?
			WHEN f.source_status='suppressed' THEN ?
			WHEN f.source_status<>'active' THEN ?
			WHEN f.triage_status IN ('closed','risk_accepted') THEN ?
			WHEN f.category='vulnerability' AND COALESCE(json_extract(f.body_json,'$.package_name'),'')<>'' THEN
				CASE WHEN COALESCE(json_extract(f.body_json,'$.fixed_version'),'')<>'' THEN ? ELSE ? END
			ELSE ? END)=?`)
		args = append(args, CheckResolution, CheckSuppression, CheckSource, CheckDecision, CheckFix, CheckVersion, CheckScope, task)
	}
	page, err := readFilteredFindingPage(ctx, tx, q, " WHERE "+strings.Join(clauses, " AND "), args)
	if err != nil {
		return FindingPage{}, err
	}
	if err := tx.Commit(); err != nil {
		return FindingPage{}, fmt.Errorf("finish search: %w", err)
	}
	return page, nil
}
