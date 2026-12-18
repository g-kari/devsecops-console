package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/config"
	"github.com/g-kari/dependabot-alert-notice/internal/model"
	"github.com/g-kari/dependabot-alert-notice/internal/policy"
)

const (
	maxTrendEvents       = 50000
	maxTrendObservations = 50000
	maxTrendRuns         = 10000
	maxTrendRevisions    = 10000
	trendDay             = 24 * time.Hour
)

// ErrTrendLimit indicates that the history exceeded a row budget.
var ErrTrendLimit = errors.New("履歴の集計上限を超えました")

// TrendQuery compares whole UTC days in [Start, End). AssetID only limits
// findings. Receipt scopes and local cases have independent populations.
type TrendQuery struct {
	Source, AssetID string
	Start, End      time.Time
}

// Category identifies the finding category produced by this source.
// Enrichment feeds have receipt history but no independent finding lifecycle.
func (q TrendQuery) Category() string {
	switch q.Source {
	case "dependabot", "trivy":
		return "vulnerability"
	case "github_code_scanning":
		return "code_scanning"
	case "github_secret_scanning":
		return "secret_scanning"
	}
	return ""
}

// Valid checks the same source, asset and whole-day bounds for UI and store.
func (q TrendQuery) Valid() bool {
	return IsConnectorStatusSourceV2(q.Source) && (q.AssetID == "" || securityUUID(q.AssetID)) && validTrendWindow(q.Start.UTC(), q.End.UTC()) &&
		q.Start.Equal(q.Start.Truncate(trendDay)) && q.End.Equal(q.End.Truncate(trendDay))
}

// SecurityTrendDay reports retained evidence, never a delta in total risk.
// Observed counts distinct findings per day. Transitions count events.
// Local case figures are independent of the selected source and asset.
type SecurityTrendDay struct {
	Date                                                   string
	Observed, New, Active, Aged, UnknownStatus, UnknownAge int
	SourceTrendEvidence
	MissingReferences int // Subset of Unclassified, before asset and monitoring filters.
	TrendCoverageEvidence
	InternalReceipts, UnknownReceipts int
	Scopes                            int
	InventoryState                    string
	Expected, Verified                int
	DailyCaseSummary
}

// DailyCaseSummary reports the local backlog before the next UTC midnight
// and closures in that day. Truncation discards all local counts.
type DailyCaseSummary struct {
	HasCases, CasesTruncated                  bool
	Open, OldestDays, Overdue, Closed, OnTime int
	MeanHours                                 float64
}

// QuerySecurityTrends uses one read transaction so receipts, events and
// observations cannot come from different ingests. No current state is replayed.
func (s *Store) QuerySecurityTrends(ctx context.Context, q TrendQuery) ([]SecurityTrendDay, error) {
	if !q.Valid() {
		return nil, fmt.Errorf("invalid trend window or source")
	}
	q.Start, q.End = q.Start.UTC(), q.End.UTC()
	if err := s.lockSummaryRead(ctx); err != nil {
		return nil, fmt.Errorf("wait for trend summary: %w", err)
	}
	defer s.mu.RUnlock()
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, fmt.Errorf("begin trend summary: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	days := make([]SecurityTrendDay, q.End.Sub(q.Start)/trendDay)
	for i := range days {
		days[i].Date = q.Start.AddDate(0, 0, i).Format(time.DateOnly)
		days[i].InventoryState = "unknown"
	}
	if q.Category() != "" {
		if err := readDailyFindings(ctx, tx, q, days); err != nil {
			return nil, fmt.Errorf("daily findings: %w", err)
		}
	}
	if err := readDailyCoverage(ctx, tx, q, days); err != nil {
		return nil, fmt.Errorf("daily coverage: %w", err)
	}
	// Shortening the date window cannot reduce the pre-window case history.
	// Keep independent source evidence usable when the local ledger is full.
	if err := readDailyCases(ctx, tx, q, days); errors.Is(err, ErrTrendLimit) {
		for i := range days {
			days[i].DailyCaseSummary = DailyCaseSummary{CasesTruncated: true}
		}
	} else if err != nil {
		return nil, fmt.Errorf("daily local cases: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("finish trend summary: %w", err)
	}
	return days, nil
}

// Date-only bounds sort before every UTC timestamp on that date, including
// integral seconds. Apply the budget before optional asset and policy filters.
func (q TrendQuery) readRows(ctx context.Context, tx *sql.Tx, query string, limit int, visit func(*sql.Rows) error) error {
	rows, err := tx.QueryContext(ctx, query, q.Source, q.Start.Format(time.DateOnly), q.End.Format(time.DateOnly), limit+1)
	if err != nil {
		return fmt.Errorf("query trend range: %w", err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		if limit == 0 {
			return ErrTrendLimit
		}
		limit--
		if err := visit(rows); err != nil {
			return fmt.Errorf("read trend row: %w", err)
		}
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("iterate trend range: %w", err)
	}
	return nil
}

const trendObservationsSQL = `SELECT o.observed_at,o.finding_id,f.asset_id,a.native_id,f.first_seen,
    coalesce(json_extract(o.body_json,'$.observed_source_status'),'')
    FROM observations o JOIN findings f ON f.id=o.finding_id JOIN assets a ON a.id=f.asset_id
    WHERE o.source=? AND o.observed_at>=? AND o.observed_at<? LIMIT ?`

// Limit the source ledger before looking up optional references. A missing
// finding or asset must consume the same budget as a fully linked event.
const trendEventsSQL = `SELECT e.timestamp,e.entity_id,f.asset_id,a.native_id,e.event_type,
    coalesce(json_extract(e.body_json,'$.previous_source_status'),''),
    coalesce(json_extract(e.body_json,'$.next_source_status'),''),
    CASE WHEN e.event_type='finding.created' THEN EXISTS(
        SELECT 1 FROM observations c WHERE c.finding_id=e.entity_id AND c.observed_at=e.timestamp
            AND c.source=e.actor AND c.fingerprint=e.after_ref)
    ELSE o.id IS NOT NULL END
    FROM (SELECT timestamp,entity_id,actor,event_type,after_ref,body_json FROM events
        WHERE actor=? AND timestamp>=? AND timestamp<?
          AND event_type IN ('finding.created','finding.source_status_changed') LIMIT ?) e
    LEFT JOIN findings f ON f.id=e.entity_id LEFT JOIN assets a ON a.id=f.asset_id
    LEFT JOIN observations o ON o.id=json_extract(e.body_json,'$.observation_id')
        AND o.finding_id=e.entity_id AND o.source=e.actor AND o.observed_at=e.timestamp
        AND o.ingest_run_id=json_extract(e.body_json,'$.ingest_run_id') AND o.fingerprint=e.after_ref`

func readDailyFindings(ctx context.Context, tx *sql.Tx, q TrendQuery, days []SecurityTrendDay) error {
	targets, scoped := ctx.Value(findingTargetsKey{}).([]config.Target)
	monitored := policy.MonitoringMatcher(targets)
	include := func(asset, native string) bool {
		if q.AssetID != "" && asset != q.AssetID {
			return false
		}
		if !scoped || q.Source != "dependabot" {
			return true
		}
		owner, repo, ok := strings.Cut(native, "/")
		return ok && monitored(owner, repo)
	}
	type key struct {
		day int
		id  string
	}
	type observation struct {
		at     time.Time
		first  string
		status model.SourceStatus
	}
	latest := map[key]observation{}
	err := q.readRows(ctx, tx, trendObservationsSQL, maxTrendObservations, func(rows *sql.Rows) error {
		var raw, id, asset, native string
		var current observation
		if err := rows.Scan(&raw, &id, &asset, &native, &current.first, &current.status); err != nil {
			return fmt.Errorf("scan observation: %w", err)
		}
		if !include(asset, native) {
			return nil
		}
		at, err := connectorStatusTime(raw)
		if err != nil {
			return err
		}
		current.at = at
		k := key{int(at.Sub(q.Start) / trendDay), id}
		previous, ok := latest[k]
		switch {
		case !ok || at.After(previous.at):
			latest[k] = current
		case at.Equal(previous.at) && previous.status != current.status:
			current.status = model.SourceStatusUnknown
			latest[k] = current
		}
		return nil
	})
	if err != nil {
		return err
	}
	for k, last := range latest {
		d := &days[k.day]
		d.Observed++
		switch last.status {
		case model.SourceStatusActive:
			d.Active++
			first, err := connectorStatusTime(last.first)
			if err != nil || first.After(last.at) {
				d.UnknownAge++
			} else if last.at.Sub(first) >= 7*trendDay {
				d.Aged++
			}
		case model.SourceStatusResolved, model.SourceStatusSuppressed:
		default:
			d.UnknownStatus++
		}
	}
	created := map[string]bool{}
	return q.readRows(ctx, tx, trendEventsSQL, maxTrendEvents, func(rows *sql.Rows) error {
		var raw, id, kind string
		var asset, native sql.NullString
		var before, after model.SourceStatus
		var linked bool
		if err := rows.Scan(&raw, &id, &asset, &native, &kind, &before, &after, &linked); err != nil {
			return fmt.Errorf("scan event: %w", err)
		}
		at, err := connectorStatusTime(raw)
		if err != nil {
			return err
		}
		d := &days[at.Sub(q.Start)/trendDay]
		if !asset.Valid || !native.Valid {
			d.MissingReferences++
			d.Unclassified++
			return nil
		}
		if !include(asset.String, native.String) {
			return nil
		}
		switch {
		case kind == "finding.source_status_changed":
			d.countTransition(before, after, linked)
		case !linked || created[id]:
			d.Unclassified++
		default:
			created[id] = true
			d.New++
		}
		return nil
	})
}
