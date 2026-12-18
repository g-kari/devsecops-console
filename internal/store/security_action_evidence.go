package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/adapter"
	"github.com/g-kari/dependabot-alert-notice/internal/model"
	"github.com/g-kari/dependabot-alert-notice/internal/trivyartifact"
)

// ActionEvidence describes a retained finding and its selected observation.
// No raw reference, run cursor, error text or fingerprint leaves this query.
type ActionEvidence struct {
	FindingView
	ObservationID string
	AssetType     string
	ImageDigest   string
	Ambiguous     bool
	Position      int
	IssueIDs      []string
	PRNumber      int
	Contexts      []FindingContext
	ObservedAt    time.Time
	StartedAt     time.Time
	FinishedAt    time.Time
	RunID         string
	Scope         string
	CIRepository  string
	CICommit      string
	CITarget      string
	Result        string
	Coverage      string
	Bound         bool
}

// QueryActionEvidence reads one filtered page with its full matching record
// count. Both reads share one snapshot. The observation lookup is confined to
// that page and uses the same source filter and tie-break as projectFinding.
func (s *Store) QueryActionEvidence(ctx context.Context, query FindingQuery) ([]ActionEvidence, int, error) {
	return s.queryActionEvidence(ctx, query, nil)
}

func (s *Store) queryActionEvidence(ctx context.Context, query FindingQuery, include func(ActionEvidence) bool) ([]ActionEvidence, int, error) {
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
	from := " FROM " + scope.table + " f JOIN assets a ON a.id=f.asset_id"
	args = append(scope.args, args...)
	var total int
	if err := tx.QueryRowContext(ctx, "SELECT COUNT(*)"+from+where, args...).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("count action records: %w", err)
	}
	capacity := query.Limit
	if include != nil {
		// Board membership is decided by the first occurrence of each
		// verified target, not by the raw finding offset.
		query.Limit, query.Offset = total, 0
	}
	pageArgs := append(args, query.Limit, query.Offset)
	join, order := findingOrderSQL(query.CaseOrder)
	rows, err := actionEvidenceRows(ctx, tx, from+join+where+order, query.Source, pageArgs...)
	if err != nil {
		return nil, 0, fmt.Errorf("read action evidence: %w", err)
	}
	defer func() { _ = rows.Close() }()
	items := make([]ActionEvidence, 0, capacity)
	position := query.Offset
	for rows.Next() {
		record, err := scanActionEvidence(rows)
		if err != nil {
			return nil, 0, fmt.Errorf("project action evidence: %w", err)
		}
		item := record.ActionEvidence
		item.Position = position
		position++
		if include == nil || include(item) {
			items = append(items, item)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, 0, fmt.Errorf("iterate action evidence: %w", err)
	}
	if include != nil && len(items) != 0 {
		if err := readActionReferences(ctx, tx, items); err != nil {
			return nil, 0, fmt.Errorf("read action references: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, 0, fmt.Errorf("finish action evidence: %w", err)
	}
	return items, total, nil
}

// The board and the detail must select exactly the same observation, even
// with ties or no observation. Selection is internal SQL, values are bound.
func actionEvidenceRows(ctx context.Context, tx *sql.Tx, selection, source string, args ...any) (*sql.Rows, error) {
	var sourceClause string
	if source != "" {
		sourceClause = " AND latest.source=?"
		args = append(args, source)
	}
	stmt := `WITH page AS (
		SELECT f.id,f.asset_id,f.body_json,f.last_seen,f.fingerprint,a.native_id,a.environment,
			a.type,a.provider,a.account,a.region` + selection + `
	)
	SELECT p.id,p.asset_id,p.body_json,p.native_id,p.environment,p.type,p.provider,p.account,p.region,
		coalesce(o.id,''),coalesce(o.account,''),EXISTS (
			SELECT 1 FROM observations peer WHERE peer.finding_id=p.id
			AND peer.observed_at=o.observed_at AND peer.id<>o.id
		),
		coalesce(o.source,''),coalesce(o.source_finding_id,''),coalesce(o.observed_at,''),
		coalesce(r.id,''),coalesce(r.scope,''),coalesce(r.result,''),coalesce(r.coverage,''),
		coalesce(r.started_at,''),coalesce(r.finished_at,''),
		coalesce(o.fingerprint,''),coalesce(r.connector,''),
		CASE WHEN r.connector='trivy' THEN json_extract(r.body_json,'$.trivy_ci') END,
		coalesce(o.id<>'' AND o.fingerprint<>'' AND o.fingerprint=p.fingerprint AND r.connector=o.source,0)
	FROM (SELECT page.*,row_number() OVER () AS position FROM page) p
	LEFT JOIN observations o ON o.id=(
		SELECT latest.id FROM observations latest WHERE latest.finding_id=p.id` +
		sourceClause + " ORDER BY " + securityTimeDescending("latest.observed_at") + `,latest.id DESC LIMIT 1
	) LEFT JOIN ingest_runs r ON r.id=o.ingest_run_id
	ORDER BY p.position`
	rows, err := tx.QueryContext(ctx, stmt, args...)
	if err != nil {
		return nil, fmt.Errorf("select observation and run: %w", err)
	}
	return rows, nil
}

// Keep the binding fields inside the transaction, out of the web projection.
type actionRecord struct {
	ActionEvidence
	asset                  model.Asset
	fingerprint, connector string
}

func scanActionEvidence(rows *sql.Rows) (actionRecord, error) {
	var item actionRecord
	var id, asset, body, account, observed, started, finished string
	var provenance sql.NullString
	err := rows.Scan(&id, &asset, &body, &item.AssetNativeID, &item.AssetEnvironment,
		&item.asset.Type, &item.asset.Provider, &item.asset.Account, &item.asset.Region,
		&item.ObservationID, &account, &item.Ambiguous,
		&item.Source, &item.SourceFindingID, &observed,
		&item.RunID, &item.Scope, &item.Result, &item.Coverage, &started, &finished,
		&item.fingerprint, &item.connector, &provenance, &item.Bound)
	if err != nil {
		return actionRecord{}, fmt.Errorf("scan action record: %w", err)
	}
	if err := json.Unmarshal([]byte(body), &item.Finding); err != nil {
		return actionRecord{}, fmt.Errorf("decode action record: %w", err)
	}
	if item.ID != id || item.AssetID != asset {
		return actionRecord{}, fmt.Errorf("inconsistent action record identity")
	}
	item.asset.ID, item.asset.NativeID, item.asset.Environment = asset, item.AssetNativeID, item.AssetEnvironment
	item.AssetType = item.asset.Type
	// Missing or invalid times are treated as unknown, never as fresh.
	item.ObservedAt, _ = time.Parse(time.RFC3339Nano, observed)
	item.StartedAt, _ = time.Parse(time.RFC3339Nano, started)
	item.FinishedAt, _ = time.Parse(time.RFC3339Nano, finished)
	item.Bound = item.Bound && !item.Ambiguous && !item.ObservedAt.IsZero() && item.ObservedAt.Equal(item.LastSeen)
	switch item.Source {
	case "trivy":
		item.Bound = item.Bound && account == item.Scope
		if item.asset.Provider == "trivy" && item.AssetType == "container_image" && adapter.ValidTrivyDigest(item.AssetNativeID) {
			item.ImageDigest = item.AssetNativeID
		}
		if item.Bound && provenance.Valid {
			var ci model.TrivyCIProvenance
			if json.Unmarshal([]byte(provenance.String), &ci) == nil && trivyartifact.ValidIdentity(ci) &&
				trivyartifact.IngestRunID(item.Scope, ci) == item.RunID {
				item.CIRepository, item.CICommit, item.CITarget = ci.Repository, ci.Commit, ci.Target
			} else {
				item.Bound = false
			}
		}
	case "dependabot":
		owner, _, ok := strings.Cut(item.AssetNativeID, "/")
		item.Bound = item.Bound && ok && account == owner &&
			(strings.EqualFold(item.Scope, owner) || strings.EqualFold(item.Scope, item.AssetNativeID))
	case "github_code_scanning", "github_secret_scanning":
		owner, _, ok := strings.Cut(item.AssetNativeID, "/")
		item.Bound = item.Bound && ok && account == owner && item.Scope == item.AssetNativeID
	default:
		item.Bound = false
	}
	return item, nil
}
