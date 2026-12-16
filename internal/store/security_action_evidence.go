package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"slices"
	"time"
)

// ActionEvidence describes a retained finding and its selected observation.
// No raw reference, run cursor, error text or fingerprint leaves this query.
type ActionEvidence struct {
	FindingView
	ObservedAt time.Time
	StartedAt  time.Time
	FinishedAt time.Time
	RunID      string
	Scope      string
	Result     string
	Coverage   string
	Bound      bool
}

// QueryActionEvidence reads one filtered page with its full matching record
// count. Both reads share one snapshot. The observation lookup is confined to
// that page and uses the same source filter and tie-break as projectFinding.
func (s *Store) QueryActionEvidence(ctx context.Context, query FindingQuery) ([]ActionEvidence, int, error) {
	if err := validateFindingQuery(query); err != nil {
		return nil, 0, fmt.Errorf("validate action query: %w", err)
	}
	if err := s.lockSummaryRead(ctx); err != nil {
		return nil, 0, fmt.Errorf("wait for action evidence: %w", err)
	}
	defer s.mu.RUnlock()
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, 0, fmt.Errorf("begin action evidence: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	scope, err := readFindingScope(ctx, tx)
	if err != nil {
		return nil, 0, err
	}
	where, args := findingQuerySQL(query)
	from := " FROM " + scope.table + " f JOIN assets a ON a.id=f.asset_id" + where
	args = append(scope.args, args...)
	var total int
	if err := tx.QueryRowContext(ctx, "SELECT COUNT(*)"+from, args...).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("count action records: %w", err)
	}
	pageArgs := append(slices.Clone(args), query.Limit, query.Offset)
	source := ""
	if query.Source != "" {
		source = " AND latest.source=?"
		pageArgs = append(pageArgs, query.Source)
	}
	stmt := `WITH page AS (
		SELECT f.id,f.asset_id,f.body_json,f.last_seen,f.fingerprint,a.native_id,a.environment` +
		from + " ORDER BY " + securityTimeDescending("f.last_seen") + `,f.id LIMIT ? OFFSET ?
	)
	SELECT p.id,p.asset_id,p.body_json,p.native_id,p.environment,
		coalesce(o.source,''),coalesce(o.source_finding_id,''),coalesce(o.observed_at,''),
		coalesce(r.id,''),coalesce(r.scope,''),coalesce(r.result,''),coalesce(r.coverage,''),
		coalesce(r.started_at,''),coalesce(r.finished_at,''),
		coalesce(o.id<>'' AND o.fingerprint<>'' AND o.fingerprint=p.fingerprint AND r.connector=o.source,0)
	FROM page p LEFT JOIN observations o ON o.id=(
		SELECT latest.id FROM observations latest WHERE latest.finding_id=p.id` +
		source + " ORDER BY " + securityTimeDescending("latest.observed_at") + `,latest.id DESC LIMIT 1
	) LEFT JOIN ingest_runs r ON r.id=o.ingest_run_id
	ORDER BY ` + securityTimeDescending("p.last_seen") + ",p.id"
	rows, err := tx.QueryContext(ctx, stmt, pageArgs...)
	if err != nil {
		return nil, 0, fmt.Errorf("read action evidence: %w", err)
	}
	defer func() { _ = rows.Close() }()
	items := make([]ActionEvidence, 0, query.Limit)
	for rows.Next() {
		item, err := scanActionEvidence(rows)
		if err != nil {
			return nil, 0, fmt.Errorf("project action evidence: %w", err)
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, fmt.Errorf("iterate action evidence: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return nil, 0, fmt.Errorf("finish action evidence: %w", err)
	}
	return items, total, nil
}

func scanActionEvidence(rows *sql.Rows) (ActionEvidence, error) {
	var item ActionEvidence
	var id, asset, body, observed, started, finished string
	err := rows.Scan(&id, &asset, &body, &item.AssetNativeID, &item.AssetEnvironment,
		&item.Source, &item.SourceFindingID, &observed,
		&item.RunID, &item.Scope, &item.Result, &item.Coverage, &started, &finished, &item.Bound)
	if err != nil {
		return ActionEvidence{}, fmt.Errorf("scan action record: %w", err)
	}
	if err := json.Unmarshal([]byte(body), &item.Finding); err != nil {
		return ActionEvidence{}, fmt.Errorf("decode action record: %w", err)
	}
	if item.ID != id || item.AssetID != asset {
		return ActionEvidence{}, fmt.Errorf("inconsistent action record identity")
	}
	// Missing or invalid times are treated as unknown, never as fresh.
	item.ObservedAt, _ = time.Parse(time.RFC3339Nano, observed)
	item.StartedAt, _ = time.Parse(time.RFC3339Nano, started)
	item.FinishedAt, _ = time.Parse(time.RFC3339Nano, finished)
	item.Bound = item.Bound && item.ObservedAt.Equal(item.LastSeen)
	return item, nil
}
