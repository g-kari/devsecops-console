package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/findingpreviewbridge"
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

// QuerySavedFindings filters the original page-local search before paging.
func (s *Store) QuerySavedFindings(ctx context.Context, q FindingQuery, environment string, task SavedTask) (FindingPage, error) {
	return s.QuerySavedFindingsAt(ctx, q, SavedFilters{Environment: environment, Task: task}, time.Now().UTC())
}

// SavedFilters refines a native query. Assignment is presence, never a name
// or an owner rank. Priority selects the base preview at the reference time.
type SavedFilters struct {
	Environment, Assignment, Priority string
	Task                              SavedTask
}

// Valid reports whether the refinements are recognized by this reader.
func (f SavedFilters) Valid() bool {
	return validSecurityQueryText(f.Environment, 256) && f.Task >= AllTasks && f.Task <= CheckSource &&
		slices.Contains([]string{"", "assigned", "unassigned"}, f.Assignment) &&
		slices.Contains([]string{"", "incident", "immediate", "today", "next_business_day", "planned", "unavailable"}, f.Priority)
}

// QuerySavedFindingsAt evaluates the current scoped snapshot at a single clock.
func (s *Store) QuerySavedFindingsAt(ctx context.Context, q FindingQuery, filters SavedFilters, at time.Time) (FindingPage, error) {
	if err := validateFindingQuery(q); err != nil {
		return FindingPage{}, fmt.Errorf("validate saved search: %w", err)
	}
	if !filters.Valid() || !securityTime(at) {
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
	switch filters.Assignment {
	case "assigned":
		clauses = append(clauses, "c.owner IS NOT NULL")
	case "unassigned":
		clauses = append(clauses, "c.owner IS NULL")
	}
	if environment := filters.Environment; environment != "" {
		clauses = append(clauses, "(a.environment=? OR EXISTS (SELECT 1 FROM finding_contexts c WHERE c.finding_id=f.id AND c.asset_id=a.id AND c.environment=?))")
		args = append(args, environment, environment)
	}
	if task := filters.Task; task != AllTasks {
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
	if len(clauses) > 0 {
		where = " WHERE " + strings.Join(clauses, " AND ")
	}
	page, err := readFilteredFindingPage(ctx, tx, q, where, args, filters, at)
	if err != nil {
		return FindingPage{}, err
	}
	if err := tx.Commit(); err != nil {
		return FindingPage{}, fmt.Errorf("finish search: %w", err)
	}
	return page, nil
}

// Evaluate only scoped matches of the cheaper filters. The normal detail
// preview and this filter use identical provenance and evidence validation.
// No result is returned if the request times out partway through the scan.
func matchingPreviewIDs(ctx context.Context, tx *sql.Tx, query string, args []any, priority string, at time.Time) (string, error) {
	rows, err := tx.QueryContext(ctx, query, args...)
	if err != nil {
		return "", fmt.Errorf("select preview candidates: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return "", fmt.Errorf("read preview candidate: %w", err)
		}
		snapshot, err := readFindingPreviewSnapshot(ctx, tx, id, at)
		if err != nil {
			return "", fmt.Errorf("read priority filter: %w", err)
		}
		f := snapshot.Finding
		_, preview, err := findingpreviewbridge.Build(f.Finding, snapshot.Asset, f.Source, f.SourceFindingID, snapshot.Enrichment, at)
		if err != nil {
			return "", fmt.Errorf("evaluate priority filter: %w", err)
		}
		value := "unavailable"
		if preview.ScoreResult != nil {
			value = preview.ScoreResult.Priority
		}
		if value == priority {
			ids = append(ids, id)
		}
	}
	if err := rows.Err(); err != nil {
		return "", fmt.Errorf("iterate preview candidates: %w", err)
	}
	data, err := json.Marshal(ids)
	if err != nil {
		return "", fmt.Errorf("encode priority matches: %w", err)
	}
	return string(data), nil
}
