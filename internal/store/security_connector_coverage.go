package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// ConnectorCoverageItem keeps the latest attributed completion separate from
// the most recent success. A nil count must not be interpreted as zero.
type ConnectorCoverageItem struct {
	ConnectorTarget
	Status        string               `json:"status"`
	ResultCount   *int                 `json:"result_count"`
	LatestAttempt *ConnectorRunSummary `json:"latest_attempt"`
	LastSuccess   *ConnectorRunSummary `json:"last_success"`
}

// ConnectorCoverageGroup describes only one principal and one unit of measure.
type ConnectorCoverageGroup struct {
	Kind              string   `json:"target_kind"`
	Subject           string   `json:"subject"`
	TargetDenominator *int     `json:"target_denominator"`
	AssetDenominator  *int     `json:"asset_denominator"`
	VerifiedTargets   *int     `json:"verified_targets"`
	CoverageRate      *float64 `json:"coverage_rate"`
}

// ConnectorCoveragePage reports group totals for the whole snapshot. Scope
// filtering and pagination affect only Items and the matching Total.
type ConnectorCoveragePage struct {
	Source                 string                   `json:"source"`
	AsOf                   time.Time                `json:"as_of"`
	Basis                  string                   `json:"basis"`
	InventoryState         string                   `json:"inventory_state"`
	CurrentPolicyRevision  *uint64                  `json:"current_policy_revision,omitempty"`
	Revision               *uint64                  `json:"config_revision"`
	ValidFrom              *time.Time               `json:"valid_from"`
	ValidUntil             *time.Time               `json:"valid_until"`
	Groups                 []ConnectorCoverageGroup `json:"groups"`
	Items                  []ConnectorCoverageItem  `json:"items"`
	Total                  int                      `json:"total"`
	Limit                  int                      `json:"limit"`
	Offset                 int                      `json:"offset"`
	HasHistory             bool                     `json:"-"`
	savedTargets           []ConnectorTarget
	allTargets             []ConnectorCoverageItem
	expired                bool
	summaryUsesPageTargets bool // the selected view has already established the summary scope
}

// ProjectTargets groups an already ordered, unpaged inventory before filtering.
// An unverified current-settings view has no historical denominator.
func (p *ConnectorCoveragePage) ProjectTargets(items []ConnectorCoverageItem, scope string) {
	p.allTargets = items
	for _, item := range items {
		n := len(p.Groups)
		if n == 0 || p.Groups[n-1].Kind != item.Kind || p.Groups[n-1].Subject != item.Subject {
			g := ConnectorCoverageGroup{Kind: item.Kind, Subject: item.Subject}
			if p.InventoryState == "complete" {
				g.TargetDenominator = new(0)
				if p.Basis == "inventory" {
					g.VerifiedTargets = new(0)
					if item.Kind != "cve_selection" {
						g.AssetDenominator = g.TargetDenominator
					}
				}
			}
			p.Groups = append(p.Groups, g)
		}
		g := &p.Groups[len(p.Groups)-1]
		if g.TargetDenominator != nil {
			*g.TargetDenominator++
			if item.Status == "unknown" {
				g.VerifiedTargets = nil
			}
			if g.VerifiedTargets != nil && (item.Status == "success" || item.Status == "success_zero") {
				*g.VerifiedTargets++
			}
		}
		if scope != "" && item.Scope != scope {
			continue
		}
		if p.Total >= p.Offset && len(p.Items) < p.Limit {
			p.Items = append(p.Items, item)
		}
		p.Total++
	}
	for i := range p.Groups {
		g := &p.Groups[i]
		if g.VerifiedTargets != nil {
			g.CoverageRate = new(float64(*g.VerifiedTargets) / float64(*g.TargetDenominator))
		}
	}
}

// QueryConnectorCoverage selects the half-open configuration interval at AsOf
// and reads only scalar evidence explicitly linked to its target identities.
func (s *Store) QueryConnectorCoverage(ctx context.Context, q ConnectorStatusQuery) (ConnectorCoveragePage, error) {
	if !IsConnectorStatusSourceV2(q.Source) || q.Scope != "" && !validTrendScope(q.Source, q.Scope) || !securityTime(q.AsOf) || !securityTime(q.AsOf.UTC()) || validateSecurityPagination(q.Limit, q.Offset) != nil {
		return ConnectorCoveragePage{}, fmt.Errorf("invalid connector coverage query")
	}
	if err := s.lockSummaryRead(ctx); err != nil {
		return ConnectorCoveragePage{}, fmt.Errorf("wait for connector coverage: %w", err)
	}
	defer s.mu.RUnlock()
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return ConnectorCoveragePage{}, fmt.Errorf("begin connector coverage: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	p, err := readConnectorCoverage(ctx, tx, q)
	if err != nil {
		return ConnectorCoveragePage{}, err
	}
	if err := tx.Commit(); err != nil {
		return ConnectorCoveragePage{}, fmt.Errorf("finish connector coverage: %w", err)
	}
	return p, nil
}

func readConnectorCoverage(ctx context.Context, tx *sql.Tx, q ConnectorStatusQuery) (ConnectorCoveragePage, error) {
	p := ConnectorCoveragePage{Source: q.Source, AsOf: q.AsOf.UTC(), Basis: "inventory", InventoryState: "unknown", Limit: q.Limit, Offset: q.Offset, Items: []ConnectorCoverageItem{}, Groups: []ConnectorCoverageGroup{}}
	at := p.AsOf.Format(inventoryClock)
	var from, until string
	var rev int64
	var count, versions int
	err := tx.QueryRowContext(ctx, `SELECT revision,valid_from,valid_until,state,target_count,count(*) OVER ()
 FROM connector_inventories WHERE source=? AND valid_from<=? AND valid_until>? LIMIT 1`, q.Source, at, at).Scan(&rev, &from, &until, &p.InventoryState, &count, &versions)
	if errors.Is(err, sql.ErrNoRows) {
		// Do not use live settings to fill a gap in retained history.
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM connector_inventories WHERE source=?), EXISTS(SELECT 1 FROM connector_inventories WHERE source=? AND valid_until<=?)`, q.Source, q.Source, at).Scan(&p.HasHistory, &p.expired); err != nil {
			return ConnectorCoveragePage{}, fmt.Errorf("read connector history boundary: %w", err)
		}
		if q.Source == "dependabot" && !p.HasHistory {
			if err := readSavedDependabot(ctx, tx, &p, q.Scope); err != nil {
				return ConnectorCoveragePage{}, fmt.Errorf("read saved monitoring targets: %w", err)
			}
		}
	} else if err != nil {
		return ConnectorCoveragePage{}, fmt.Errorf("read connector inventory: %w", err)
	} else {
		start, err1 := time.Parse(inventoryClock, from)
		end, err2 := time.Parse(inventoryClock, until)
		if versions != 1 || err1 != nil || err2 != nil || count < 0 || count > 1000 || p.AsOf.Before(start) || !p.AsOf.Before(end) {
			return ConnectorCoveragePage{}, ErrInvalidConnectorSnapshot
		}
		p.HasHistory, p.Revision, p.ValidFrom, p.ValidUntil = true, new(uint64(rev)), &start, &end
		items, err := readInventoryTargets(ctx, tx, p)
		if err != nil {
			return ConnectorCoveragePage{}, err
		}
		inv := ConnectorInventory{Source: p.Source, Revision: rev, ValidFrom: start, ValidUntil: end, State: p.InventoryState}
		for _, item := range items {
			inv.Targets = append(inv.Targets, item.ConnectorTarget)
		}
		if len(items) != count || !validInventory(inv) {
			return ConnectorCoveragePage{}, ErrInvalidConnectorSnapshot
		}
		p.ProjectTargets(items, q.Scope)
	}
	return p, nil
}

// Rank inside the exact binding, never across all runs for a scope. At most
// two scalar rows per configured target leave SQLite, including on old ledgers.
func readInventoryTargets(ctx context.Context, tx *sql.Tx, p ConnectorCoveragePage) ([]ConnectorCoverageItem, error) {
	order := securityTimeDescending("r.started_at") + ", r.id DESC"
	rows, err := tx.QueryContext(ctx, `WITH ranked AS (
 SELECT t.id AS target_id, r.id, r.connector, r.scope, r.started_at, r.finished_at, r.result, r.coverage,
 e.permission_denied,e.result_count,
 row_number() OVER(PARTITION BY t.id ORDER BY `+order+`) AS latest,
 row_number() OVER(PARTITION BY t.id, r.result ORDER BY `+securityTimeDescending("r.finished_at")+", "+order+`) AS completion
 FROM connector_targets t JOIN connector_target_evidence e ON e.target_id=t.id
 LEFT JOIN ingest_runs r ON r.id=e.run_id
 WHERE t.source=? AND t.revision=?
 )
 SELECT t.kind,t.subject,t.scope,r.target_id,r.id,r.connector,r.scope,r.started_at,r.finished_at,r.result,r.coverage,
 r.permission_denied,r.result_count,r.latest,r.completion FROM connector_targets t
 LEFT JOIN ranked r ON r.target_id=t.id AND (r.latest=1 OR (r.result='success' AND r.completion=1))
 WHERE t.source=? AND t.revision=? ORDER BY t.kind,t.subject,t.scope,r.latest LIMIT 2001`, p.Source, *p.Revision, p.Source, *p.Revision)
	if err != nil {
		return nil, fmt.Errorf("read inventory targets: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var items []ConnectorCoverageItem
	for rows.Next() {
		var t ConnectorTarget
		var id, source, scope, started, finished, result, coverage sql.NullString
		var targetID, latest, completion sql.NullInt64
		var denied *bool
		var count *int
		if err := rows.Scan(&t.Kind, &t.Subject, &t.Scope, &targetID, &id, &source, &scope, &started, &finished, &result, &coverage, &denied, &count, &latest, &completion); err != nil {
			return nil, fmt.Errorf("scan inventory target: %w", err)
		}
		if len(items) == 0 || items[len(items)-1].ConnectorTarget != t {
			items = append(items, ConnectorCoverageItem{ConnectorTarget: t, Status: "not_collected"})
		}
		if !targetID.Valid {
			continue
		}
		if source.String != p.Source || scope.String != t.Scope || denied == nil {
			return nil, ErrInvalidConnectorSnapshot
		}
		run, err := connectorSummary(ConnectorRunSummary{ID: id.String, Result: result.String, Coverage: coverage.String}, started.String, finished, p.AsOf)
		if err != nil || !validTargetReceipt(run, *p.ValidFrom, *p.ValidUntil, *denied, count) {
			return nil, ErrInvalidConnectorSnapshot
		}
		item := &items[len(items)-1]
		if run.Result == "success" && completion.Int64 == 1 {
			item.LastSuccess = run
		}
		if latest.Int64 == 1 {
			item.LatestAttempt = run
			switch {
			case run.Future:
				item.Status = "unknown"
			case *denied:
				item.Status = "permission_denied"
			case run.Result == "failed":
				item.Status = "failed"
			case run.Result == "partial" || run.Coverage == "partial":
				item.Status = "partial"
			case count == nil:
				item.Status = "unknown"
			case *count == 0:
				item.Status, item.ResultCount = "success_zero", count
			default:
				item.Status, item.ResultCount = "success", count
			}
		}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate inventory targets: %w", err)
	}
	return items, nil
}
