package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math"
	"slices"
	"time"
)

// DependabotSettings contains only the policy-filtered names and revision
// observed at a settings save. It cannot assign an attempt to a principal.
type DependabotSettings struct {
	Revision uint64
	State    string
	Targets  []ConnectorTarget
}

func (d DependabotSettings) valid() bool {
	if d.Revision > math.MaxInt64 || len(d.Targets) > 1000 {
		return false
	}
	if len(d.Targets) == 0 {
		return d.State == "not_configured" || d.State == "known_empty" || d.State == "unknown"
	}
	state := "complete"
	for _, t := range d.Targets {
		if t.Subject != "unknown" || !validGitHubInventoryScope(t.Kind, t.Scope) {
			return false
		}
		if t.Kind == "owner" {
			state = "open"
		}
	}
	return d.State == state
}

// SaveDependabotSettings records a successful settings save atomically. Later
// saves delimit older versions without rewriting prior evidence. A missing
// revision or a reversed clock must not extend the previous version.
func (s *Store) SaveDependabotSettings(ctx context.Context, d DependabotSettings, at time.Time) error {
	if !securityTime(at.UTC()) || !d.valid() {
		return fmt.Errorf("invalid Dependabot settings observation")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin Dependabot settings observation: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	clock := at.UTC().Format(inventoryClock)
	result, err := tx.ExecContext(ctx, `INSERT INTO dependabot_settings_versions(revision,saved_at,state,target_count)
 SELECT ?,?,?,? WHERE NOT EXISTS (SELECT 1 FROM dependabot_settings_versions WHERE revision>=? OR saved_at>=?)`, d.Revision, clock, d.State, len(d.Targets), d.Revision, clock)
	if err != nil {
		return fmt.Errorf("save Dependabot settings version: %w", err)
	}
	n, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("verify Dependabot settings version: %w", err)
	}
	if n != 1 {
		return fmt.Errorf("out-of-order Dependabot settings version")
	}
	for _, t := range d.Targets {
		if _, err := tx.ExecContext(ctx, `INSERT INTO dependabot_settings_targets(revision,kind,scope) VALUES(?,?,?)`, d.Revision, t.Kind, t.Scope); err != nil {
			return fmt.Errorf("save Dependabot settings target: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit Dependabot settings observation: %w", err)
	}
	return nil
}

// MatchesSavedSettings checks the entire open snapshot before scope filtering
// or paging. A replaced YAML file can retain the same revision number.
func (p ConnectorCoveragePage) MatchesSavedSettings(d DependabotSettings) bool {
	return p.Revision != nil && *p.Revision == d.Revision && p.InventoryState == d.State && slices.Equal(p.savedTargets, d.Targets)
}

func readSavedDependabot(ctx context.Context, tx *sql.Tx, p *ConnectorCoveragePage, scope string) error {
	var current DependabotSettings
	var saved string
	var count int
	var nextRevision sql.NullInt64
	var nextTime sql.NullString
	err := tx.QueryRowContext(ctx, `SELECT v.revision,v.saved_at,v.state,v.target_count,n.revision,n.saved_at
 FROM dependabot_settings_versions v LEFT JOIN dependabot_settings_versions n
 ON n.revision=(SELECT min(revision) FROM dependabot_settings_versions WHERE revision>v.revision)
 WHERE v.saved_at<=? ORDER BY v.saved_at DESC LIMIT 1`, p.AsOf.Format(inventoryClock)).
		Scan(&current.Revision, &saved, &current.State, &count, &nextRevision, &nextTime)
	if errors.Is(err, sql.ErrNoRows) {
		// A time before the first recorded save is a gap, not today's settings.
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM dependabot_settings_versions)`).Scan(&p.HasHistory); err != nil {
			return fmt.Errorf("check settings history: %w", err)
		}
		return nil
	}
	if err != nil {
		return fmt.Errorf("select settings version: %w", err)
	}
	p.HasHistory = true
	from, err := time.Parse(inventoryClock, saved)
	if err != nil || !securityTime(from) || from.After(p.AsOf) || count < 0 || count > 1000 {
		return ErrInvalidConnectorSnapshot
	}
	if nextRevision.Valid {
		if uint64(nextRevision.Int64) != current.Revision+1 {
			return nil
		}
		until, err := time.Parse(inventoryClock, nextTime.String)
		if err != nil || !until.After(p.AsOf) {
			return ErrInvalidConnectorSnapshot
		}
		p.ValidUntil = &until
	}
	rows, err := tx.QueryContext(ctx, `SELECT kind,scope FROM dependabot_settings_targets WHERE revision=? ORDER BY kind,scope COLLATE BINARY LIMIT 1001`, current.Revision)
	if err != nil {
		return fmt.Errorf("select saved settings targets: %w", err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		target := ConnectorTarget{Subject: "unknown"}
		if err := rows.Scan(&target.Kind, &target.Scope); err != nil {
			return fmt.Errorf("scan saved settings target: %w", err)
		}
		current.Targets = append(current.Targets, target)
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("iterate saved settings targets: %w", err)
	}
	if len(current.Targets) != count || !current.valid() {
		return ErrInvalidConnectorSnapshot
	}
	p.Basis, p.Revision, p.ValidFrom, p.InventoryState = "saved_settings", &current.Revision, &from, current.State
	p.savedTargets = current.Targets
	p.ProjectSettingsTargets(current.Targets, scope)
	return nil
}

// ProjectSettingsTargets lists configured targets with no attributed receipts.
func (p *ConnectorCoveragePage) ProjectSettingsTargets(targets []ConnectorTarget, scope string) {
	items := make([]ConnectorCoverageItem, 0, len(targets))
	for _, t := range targets {
		items = append(items, ConnectorCoverageItem{ConnectorTarget: t, Status: "unknown"})
	}
	p.ProjectTargets(items, scope)
}
