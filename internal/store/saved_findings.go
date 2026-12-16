package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/model"
)

// QuerySavedFindings applies environment and optional task matching before
// paging. The caller supplies the same pure task predicate used by the UI.
// Only one page of matches is retained, and only those rows need enrichment.
func (s *Store) QuerySavedFindings(ctx context.Context, q FindingQuery, environment string, match func(model.Finding) bool) (FindingPage, error) {
	if environment == "" && match == nil {
		return s.QueryFindingsPage(ctx, q)
	}
	if err := validateFindingQuery(q); err != nil {
		return FindingPage{}, fmt.Errorf("validate saved search: %w", err)
	}
	if !validSecurityQueryText(environment, 128) {
		return FindingPage{}, fmt.Errorf("invalid environment")
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return FindingPage{}, fmt.Errorf("begin search: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	where, args := findingQuerySQL(q)
	if environment != "" {
		if where == "" {
			where = " WHERE "
		} else {
			where += " AND "
		}
		where += "(a.environment=? OR EXISTS (SELECT 1 FROM finding_contexts c WHERE c.finding_id=f.id AND c.asset_id=a.id AND c.environment=?))"
		args = append(args, environment, environment)
	}
	rows, err := tx.QueryContext(ctx, "SELECT f.body_json FROM findings AS f JOIN assets AS a ON a.id=f.asset_id"+where+
		" ORDER BY "+securityTimeDescending("f.last_seen")+", f.id ASC", args...)
	if err != nil {
		return FindingPage{}, fmt.Errorf("query saved search: %w", err)
	}
	defer func() { _ = rows.Close() }()
	page := FindingPage{Limit: q.Limit, Offset: q.Offset}
	found := make([]model.Finding, 0, q.Limit)
	for rows.Next() {
		var raw []byte
		if err := rows.Scan(&raw); err != nil {
			return FindingPage{}, fmt.Errorf("read search candidate: %w", err)
		}
		keep := page.Total >= q.Offset && len(found) < q.Limit
		var f model.Finding
		if keep || match != nil {
			if err := json.Unmarshal(raw, &f); err != nil {
				return FindingPage{}, fmt.Errorf("decode search candidate: %w", err)
			}
		}
		if match != nil && !match(f) {
			continue
		}
		if keep {
			found = append(found, f)
		}
		page.Total++
	}
	if err := rows.Err(); err != nil {
		return FindingPage{}, fmt.Errorf("iterate search candidates: %w", err)
	}
	if err := rows.Close(); err != nil {
		return FindingPage{}, fmt.Errorf("close search candidates: %w", err)
	}
	for _, f := range found {
		view, err := projectFinding(ctx, tx, f, q.Source)
		if err != nil {
			return FindingPage{}, fmt.Errorf("project search result: %w", err)
		}
		page.Items = append(page.Items, view)
	}
	page.Enrichments, err = readFindingEnrichments(ctx, tx, found, time.Now().UTC())
	if err != nil {
		return FindingPage{}, fmt.Errorf("read search evidence: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return FindingPage{}, fmt.Errorf("finish search: %w", err)
	}
	return page, nil
}
