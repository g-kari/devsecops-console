package store

import (
	"context"
	"database/sql"
	"fmt"
	"regexp"
	"strings"
	"time"
)

// ConnectorTarget identifies one configured unit. Subject must be an opaque,
// non-secret UUID assigned to a principal, never a credential or login.
type ConnectorTarget struct {
	Kind    string `json:"target_kind"`
	Subject string `json:"subject"`
	Scope   string `json:"scope"`
}

// ConnectorInventory is an immutable, independently verified source snapshot.
// Complete means exhaustive for each listed kind and principal. Open permits
// partial inventories, including owner-wide settings without enumeration.
type ConnectorInventory struct {
	Source                string
	Revision              int64
	ValidFrom, ValidUntil time.Time
	State                 string
	Targets               []ConnectorTarget
}

// ConnectorEvidence binds one completed receipt to the target known to its
// producer at start. Only a verified, complete fetch may supply ResultCount.
// Never infer a binding or a count from a scope match or stored observations.
type ConnectorEvidence struct {
	Source           string
	Revision         int64
	Target           ConnectorTarget
	RunID            string
	PermissionDenied bool
	ResultCount      *int
}

// Fixed-width UTC preserves half-open interval boundaries in SQLite even
// between an integral second and the next nanosecond.
const inventoryClock = "2006-01-02T15:04:05.000000000Z"

var trivyInventoryScope = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9.-]{0,62}(:[a-zA-Z0-9][a-zA-Z0-9.-]{0,62}){0,3}$`)

func validConnectorTarget(source string, t ConnectorTarget) bool {
	if !securityUUID(t.Subject) || strings.Count(t.Subject, "-") != 4 || t.Subject == "00000000-0000-0000-0000-000000000000" {
		return false
	}
	switch source {
	case "dependabot", "github_code_scanning", "github_secret_scanning":
		return validGitHubInventoryScope(t.Kind, t.Scope)
	case "trivy":
		// Use only a preassigned scope identifier, never a path, URL or report.
		return (t.Kind == "container_image" || t.Kind == "filesystem") && trivyInventoryScope.MatchString(t.Scope)
	case "epss_feed", "kev_feed", "epss_offline", "kev_offline":
		digest, ok := strings.CutPrefix(t.Scope, "cves-sha256:")
		return t.Kind == "cve_selection" && ok && securityDigest(digest)
	}
	return false
}

func validGitHubInventoryScope(kind, scope string) bool {
	if kind == "owner" {
		return configuredDependabotOwner.MatchString(scope)
	}
	owner, repo, ok := strings.Cut(scope, "/")
	return kind == "repository" && ok && configuredDependabotOwner.MatchString(owner) && configuredDependabotRepo.MatchString(repo) && repo != "." && repo != ".."
}

func validInventory(inv ConnectorInventory) bool {
	if !IsConnectorStatusSourceV2(inv.Source) || inv.Revision < 0 || !securityTime(inv.ValidFrom.UTC()) || !securityTime(inv.ValidUntil.UTC()) || !inv.ValidFrom.Before(inv.ValidUntil) || len(inv.Targets) > 1000 {
		return false
	}
	switch inv.State {
	case "not_configured", "known_empty":
		return len(inv.Targets) == 0
	case "complete", "open":
		if len(inv.Targets) == 0 {
			return false
		}
	default:
		return false
	}
	seen := map[ConnectorTarget]bool{}
	for _, target := range inv.Targets {
		if !validConnectorTarget(inv.Source, target) || target.Kind == "owner" && inv.State != "open" {
			return false
		}
		// Ambiguous GitHub spellings are never independent denominator units.
		if target.Kind == "repository" || target.Kind == "owner" {
			target.Scope = strings.ToLower(target.Scope)
		}
		if seen[target] {
			return false
		}
		seen[target] = true
	}
	return true
}

// SaveConnectorInventory appends one bounded snapshot atomically. Retired
// targets remain in history. Gaps imply unknown configuration, not deletion.
func (s *Store) SaveConnectorInventory(ctx context.Context, inv ConnectorInventory) error {
	if !validInventory(inv) {
		return fmt.Errorf("save connector inventory: invalid snapshot")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin connector inventory: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	from, until := inv.ValidFrom.UTC().Format(inventoryClock), inv.ValidUntil.UTC().Format(inventoryClock)
	var overlap bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM connector_inventories
 WHERE source=? AND valid_from<? AND valid_until>?)`, inv.Source, until, from).Scan(&overlap); err != nil {
		return fmt.Errorf("check inventory interval: %w", err)
	}
	if overlap {
		return fmt.Errorf("save connector inventory: overlapping intervals")
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO connector_inventories(source,revision,valid_from,valid_until,state,target_count) VALUES(?,?,?,?,?,?)`, inv.Source, inv.Revision, from, until, inv.State, len(inv.Targets)); err != nil {
		return fmt.Errorf("insert inventory: %w", err)
	}
	for _, t := range inv.Targets {
		if _, err := tx.ExecContext(ctx, `INSERT INTO connector_targets(source,revision,kind,subject,scope) VALUES(?,?,?,?,?)`, inv.Source, inv.Revision, t.Kind, t.Subject, t.Scope); err != nil {
			return fmt.Errorf("insert inventory target: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit connector inventory: %w", err)
	}
	return nil
}

func validTargetReceipt(r *ConnectorRunSummary, from, until time.Time, denied bool, count *int) bool {
	return r.FinishedAt != nil && !r.StartedAt.Before(from) && r.FinishedAt.Before(until) &&
		(!denied || r.Result == "failed") && (count == nil || *count >= 0 && r.Result == "success" && r.Coverage == "full")
}

// RecordConnectorEvidence accepts explicit attribution from a trusted internal
// caller only. No collector, settings change or read path calls this method.
func (s *Store) RecordConnectorEvidence(ctx context.Context, e ConnectorEvidence) error {
	if !securityUUID(e.RunID) || !validConnectorTarget(e.Source, e.Target) {
		return fmt.Errorf("record connector evidence: invalid identity")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin connector evidence: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	var id int64
	var from, until, started string
	var finished sql.NullString
	run := ConnectorRunSummary{ID: e.RunID}
	err = tx.QueryRowContext(ctx, `SELECT t.id, i.valid_from, i.valid_until, r.started_at, r.finished_at, r.result, r.coverage
 FROM connector_targets t JOIN connector_inventories i USING(source,revision)
 JOIN ingest_runs r ON r.id=? AND r.connector=t.source AND r.scope=t.scope
 WHERE t.source=? AND t.revision=? AND t.kind=? AND t.subject=? AND t.scope=?`, e.RunID, e.Source, e.Revision, e.Target.Kind, e.Target.Subject, e.Target.Scope).Scan(&id, &from, &until, &started, &finished, &run.Result, &run.Coverage)
	if err != nil {
		return fmt.Errorf("match target to receipt: %w", err)
	}
	start, err1 := time.Parse(inventoryClock, from)
	end, err2 := time.Parse(inventoryClock, until)
	summary, err := connectorSummary(run, started, finished, end)
	if err1 != nil || err2 != nil || err != nil || !validTargetReceipt(summary, start, end, e.PermissionDenied, e.ResultCount) {
		return fmt.Errorf("record connector evidence: %w", ErrInvalidConnectorSnapshot)
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO connector_target_evidence(run_id,target_id,permission_denied,result_count) VALUES(?,?,?,?)`, e.RunID, id, e.PermissionDenied, e.ResultCount); err != nil {
		return fmt.Errorf("link target receipt: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit connector evidence: %w", err)
	}
	return nil
}
