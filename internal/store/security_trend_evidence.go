package store

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/model"
)

const (
	maxSourceTrendEvidenceRows = 1024
	maxSourceTrendBoundaryRows = 4096
)

// SourceTrendEvidence counts observations, not the population of findings.
// Zero is not proof of complete collection. Truncated discards all counts.
type SourceTrendEvidence struct {
	ObservedResolutions int
	ObservedReopens     int
	OtherTransitions    int
	Unclassified        int
	Truncated           bool
}

const querySourceTrendEvidenceSQL = `
SELECT e.timestamp,
       COALESCE(json_extract(e.body_json,'$.previous_source_status'),''),
       COALESCE(json_extract(e.body_json,'$.next_source_status'),''),
       o.id IS NOT NULL
  FROM events e
  LEFT JOIN observations o ON o.id=json_extract(e.body_json,'$.observation_id')
     AND o.finding_id=e.entity_id AND o.source=e.actor AND o.observed_at=e.timestamp
     AND o.ingest_run_id=json_extract(e.body_json,'$.ingest_run_id')
     AND o.fingerprint=e.after_ref
 WHERE e.entity_id=? AND e.actor=? AND e.event_type='finding.source_status_changed'
   AND e.timestamp>=? AND e.timestamp<?
 LIMIT ?`

// QuerySourceTrendEvidence reads one finding and reporting source in [start, end).
// It does not infer coverage, global distinct CVEs, or local triage from source changes.
func (s *Store) QuerySourceTrendEvidence(ctx context.Context, findingID, source string, start, end time.Time) (SourceTrendEvidence, error) {
	start, end = start.UTC(), end.UTC()
	if strings.TrimSpace(findingID) == "" || strings.TrimSpace(source) == "" ||
		start.IsZero() || !start.Before(end) || end.Sub(start) > 31*24*time.Hour ||
		start.Year() < 1 || end.Year() >= 9999 {
		return SourceTrendEvidence{}, fmt.Errorf("検出元傾向には対象、検出元、31日以内の有効な期間が必要")
	}
	// RFC3339Nano omits zero fractions, so the whole-second Z sorts
	// after its fractional children. Expand to second prefixes for the
	// indexed lookup, then apply exact nanosecond bounds after parsing.
	const secondPrefix = "2006-01-02T15:04:05."
	upper := end.Truncate(time.Second)
	if end.Nanosecond() != 0 {
		upper = upper.Add(time.Second)
	}
	boundaryBudget := 0
	if start.Nanosecond() != 0 || end.Nanosecond() != 0 {
		boundaryBudget = maxSourceTrendBoundaryRows
	}
	// The partial index excludes other actors and non-source events before
	// limiting candidates. A sentinel covers either true or boundary overflow.
	s.mu.RLock()
	defer s.mu.RUnlock()
	rows, err := s.db.QueryContext(ctx, querySourceTrendEvidenceSQL,
		findingID, source, start.Format(secondPrefix), upper.Format(secondPrefix), maxSourceTrendEvidenceRows+boundaryBudget+1)
	if err != nil {
		return SourceTrendEvidence{}, fmt.Errorf("検出元傾向取得失敗: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var summary SourceTrendEvidence
	inside, outside := 0, 0
	for rows.Next() {
		var at string
		var before, after model.SourceStatus
		var linked bool
		if err := rows.Scan(&at, &before, &after, &linked); err != nil {
			return SourceTrendEvidence{}, fmt.Errorf("検出元傾向読込失敗: %w", err)
		}
		timestamp, err := time.Parse(time.RFC3339Nano, at)
		if err != nil {
			return SourceTrendEvidence{}, fmt.Errorf("検出元傾向時刻解析失敗: %w", err)
		}
		if timestamp.Before(start) || !timestamp.Before(end) {
			outside++
			if outside > boundaryBudget {
				return SourceTrendEvidence{Truncated: true}, nil
			}
			continue
		}
		inside++
		if inside > maxSourceTrendEvidenceRows {
			return SourceTrendEvidence{Truncated: true}, nil
		}
		summary.countTransition(before, after, linked)
	}
	if err := rows.Err(); err != nil {
		return SourceTrendEvidence{}, fmt.Errorf("検出元傾向走査失敗: %w", err)
	}
	return summary, nil
}

func (summary *SourceTrendEvidence) countTransition(before, after model.SourceStatus, linked bool) {
	switch {
	case !linked || before == after || !knownTrendSourceStatus(before) || !knownTrendSourceStatus(after):
		summary.Unclassified++
	case before == model.SourceStatusActive && after == model.SourceStatusResolved:
		summary.ObservedResolutions++
	case before == model.SourceStatusResolved && after == model.SourceStatusActive:
		summary.ObservedReopens++
	default:
		summary.OtherTransitions++
	}
}

func knownTrendSourceStatus(state model.SourceStatus) bool {
	switch state {
	case model.SourceStatusActive, model.SourceStatusResolved, model.SourceStatusSuppressed, model.SourceStatusUnknown:
		return true
	}
	return false
}
