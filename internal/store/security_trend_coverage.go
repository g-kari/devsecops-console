package store

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/model"
)

const maxTrendCoverageRows = 1024

// Only fractional boundaries can admit out-of-window rows from whole-second
// index seeks. A separate budget prevents those rows from consuming the
// actual receipt budget, while bounding work when the boundary is very dense.
const maxTrendCoverageBoundaryRows = 4096

// TrendCoverageState describes retained receipts only, not inventory or liveness.
type TrendCoverageState string

const (
	TrendCoverageNoEvidence       TrendCoverageState = "no_evidence"
	TrendCoverageIncompleteOnly   TrendCoverageState = "incomplete_only"
	TrendCoverageFullReceiptsOnly TrendCoverageState = "full_receipts_only"
	TrendCoverageMixed            TrendCoverageState = "mixed"
	TrendCoverageTruncated        TrendCoverageState = "truncated"
)

// TrendCoverageEvidence counts recorded runs for one exact connector and scope.
// A full receipt describes that run's scope, not uninterrupted window coverage.
// Missing evidence and truncation are not zero findings or zero expected runs.
// Truncation can mean a dense boundary or too many in-window receipts.
type TrendCoverageEvidence struct {
	State              TrendCoverageState
	FullReceipts       int
	PartialReceipts    int
	IncompleteReceipts int
}

const queryTrendCoverageSQL = `
SELECT started_at,finished_at,result,coverage
  FROM ingest_runs
 WHERE connector=? AND scope=? AND started_at>=? AND started_at<?
 LIMIT ?`

const queryAttributedTrendCoverageSQL = `
SELECT r.started_at,r.finished_at,r.result,r.coverage,f.fingerprint
  FROM ingest_runs r
  LEFT JOIN dependabot_attempt_scope f ON f.ingest_run_id=r.id
 WHERE r.connector=? AND r.scope=? AND r.started_at>=? AND r.started_at<?
 LIMIT ?`

// QueryTrendCoverage reads scalar receipt metadata for starts in [start, end).
// Runs finishing at or after end count as incomplete, even if now successful.
// Callers must supply a known historical window and expected scope; this method
// cannot infer missing schedules, configured scopes, asset counts, or findings.
func (s *Store) QueryTrendCoverage(ctx context.Context, connector, scope string, start, end time.Time) (TrendCoverageEvidence, error) {
	start, end = start.UTC(), end.UTC()
	if !validTrendScope(connector, scope) || !validTrendWindow(start, end) {
		return TrendCoverageEvidence{}, fmt.Errorf("収集記録の確認には検出元、範囲、31日以内の有効な期間が必要")
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return readTrendCoverage(ctx, s.db, connector, scope, start, end)
}

type trendCoverageReader interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}

func validTrendScope(connector, scope string) bool {
	return IsConnectorStatusSourceV2(connector) && securityField(scope, true, 256) && strings.TrimSpace(scope) == scope
}

func validTrendWindow(start, end time.Time) bool {
	return securityTime(start) && securityTime(end) && start.Before(end) && end.Sub(start) <= 31*24*time.Hour
}

func readTrendCoverage(ctx context.Context, reader trendCoverageReader, connector, scope string, start, end time.Time) (TrendCoverageEvidence, error) {
	result, err := readTrendReceiptEvidence(ctx, reader, connector, scope, start, end, "")
	return result.matching, err
}

type trendReceiptEvidence struct {
	matching        TrendCoverageEvidence
	unattributed    int
	differentConfig int
}

func readTrendReceiptEvidence(ctx context.Context, reader trendCoverageReader, connector, scope string, start, end time.Time, fingerprint string) (trendReceiptEvidence, error) {
	// Optional fractional seconds can sort before their bare Z timestamp.
	// The indexed query accepts whole-second candidates, then Go filters exactly.
	const secondPrefix = "2006-01-02T15:04:05."
	upper := end.Truncate(time.Second)
	if end.Nanosecond() != 0 {
		upper = upper.Add(time.Second)
	}
	boundaryBudget := 0
	if start.Nanosecond() != 0 || end.Nanosecond() != 0 {
		boundaryBudget = maxTrendCoverageBoundaryRows
	}
	// Every candidate is either a receipt inside the window or a boundary
	// row (malformed rows are errors). This bound returns a sentinel row
	// whenever either budget is exceeded without scanning an unlimited set.
	query := queryTrendCoverageSQL
	if fingerprint != "" {
		query = queryAttributedTrendCoverageSQL
	}
	rows, err := reader.QueryContext(ctx, query, connector, scope,
		start.Format(secondPrefix), upper.Format(secondPrefix), maxTrendCoverageRows+boundaryBudget+1)
	if err != nil {
		return trendReceiptEvidence{}, fmt.Errorf("収集記録取得失敗: %w", err)
	}
	defer func() { _ = rows.Close() }()

	result := trendReceiptEvidence{matching: TrendCoverageEvidence{State: TrendCoverageNoEvidence}}
	evidence := &result.matching
	inside, outside := 0, 0
	for rows.Next() {
		var started, outcome, coverage string
		var finished, stamp sql.NullString
		var scanErr error
		if fingerprint == "" {
			scanErr = rows.Scan(&started, &finished, &outcome, &coverage)
		} else {
			scanErr = rows.Scan(&started, &finished, &outcome, &coverage, &stamp)
		}
		if scanErr != nil {
			return trendReceiptEvidence{}, fmt.Errorf("収集記録読込失敗: %w", scanErr)
		}
		at, err := connectorStatusTime(started)
		if err != nil {
			return trendReceiptEvidence{}, fmt.Errorf("収集記録開始時刻: %w", err)
		}
		if at.Before(start) || !at.Before(end) {
			outside++
			if outside > boundaryBudget {
				return trendReceiptEvidence{matching: TrendCoverageEvidence{State: TrendCoverageTruncated}}, nil
			}
			continue
		}
		inside++
		if inside > maxTrendCoverageRows {
			return trendReceiptEvidence{matching: TrendCoverageEvidence{State: TrendCoverageTruncated}}, nil
		}
		// The budget covers all same-scope rows. Do not make SQLite search
		// unbounded history merely because the expected fingerprint is rare.
		if fingerprint != "" && !stamp.Valid {
			result.unattributed++
			continue
		}
		if fingerprint != "" && stamp.String != fingerprint {
			result.differentConfig++
			continue
		}
		if err := evidence.countReceipt(at, end, finished, outcome, coverage); err != nil {
			return trendReceiptEvidence{}, fmt.Errorf("収集記録分類失敗: %w", err)
		}
	}
	if err := rows.Err(); err != nil {
		return trendReceiptEvidence{}, fmt.Errorf("収集記録走査失敗: %w", err)
	}
	evidence.classify()
	return result, nil
}

func (evidence *TrendCoverageEvidence) classify() {
	switch {
	case evidence.FullReceipts == 0 && (evidence.PartialReceipts > 0 || evidence.IncompleteReceipts > 0):
		evidence.State = TrendCoverageIncompleteOnly
	case evidence.FullReceipts > 0 && (evidence.PartialReceipts > 0 || evidence.IncompleteReceipts > 0):
		evidence.State = TrendCoverageMixed
	case evidence.FullReceipts > 0:
		evidence.State = TrendCoverageFullReceiptsOnly
	default:
		evidence.State = TrendCoverageNoEvidence
	}
}

func (e *TrendCoverageEvidence) countReceipt(start, end time.Time, finished sql.NullString, result, coverage string) error {
	switch coverage {
	case model.IngestCoverageFull, model.IngestCoveragePartial, model.IngestCoverageUnknown:
	default:
		return ErrInvalidConnectorSnapshot
	}
	if result == model.IngestResultRunning && !finished.Valid {
		e.IncompleteReceipts++
		return nil
	}
	finish, err := connectorStatusTime(finished.String)
	if err != nil || !finished.Valid || finish.Before(start) {
		return ErrInvalidConnectorSnapshot
	}
	switch result {
	case model.IngestResultSuccess, model.IngestResultPartial, model.IngestResultFailed:
	default:
		return ErrInvalidConnectorSnapshot
	}
	switch {
	case !finish.Before(end) || result == model.IngestResultFailed:
		e.IncompleteReceipts++
	case result == model.IngestResultSuccess && coverage == model.IngestCoverageFull:
		e.FullReceipts++
	case coverage == model.IngestCoveragePartial:
		e.PartialReceipts++
	default:
		e.IncompleteReceipts++
	}
	return nil
}
