package store

import (
	"context"
	"database/sql"
	"strings"
	"testing"
	"time"
)

func TestQueryTrendCoverageDistinguishesMissingFromIncompleteReceipts(t *testing.T) {
	s := New()
	t.Cleanup(func() { _ = s.Close() })
	ctx := context.Background()
	start := time.Date(2026, 12, 9, 1, 0, 0, 0, time.UTC)
	end := start.Add(time.Hour)
	const source = "dependabot"
	insertTrendCoverageRun(t, s.db, "a", source, "x", start, start, "success", "full")
	insertTrendCoverageRun(t, s.db, "b", source, "x", start.Add(time.Nanosecond), start.Add(time.Second), "success", "partial")
	insertTrendCoverageRun(t, s.db, "c", source, "x", start.Add(time.Minute), end, "success", "full")
	insertTrendCoverageRun(t, s.db, "d", source, "x", start.Add(time.Minute), time.Time{}, "running", "unknown")
	insertTrendCoverageRun(t, s.db, "e", source, "x", start.Add(time.Minute), start.Add(2*time.Minute), "failed", "unknown")
	insertTrendCoverageRun(t, s.db, "f", source, "x", start.Add(time.Minute), start.Add(2*time.Minute), "success", "unknown")
	insertTrendCoverageRun(t, s.db, "h", source, "x", start.Add(-time.Nanosecond), start, "success", "full")
	insertTrendCoverageRun(t, s.db, "i", source, "x", end, end, "success", "full")
	insertTrendCoverageRun(t, s.db, "j", source, "other", start, start, "success", "full")
	insertTrendCoverageRun(t, s.db, "k", "trivy", "x", start, start, "success", "partial")

	got, err := s.QueryTrendCoverage(ctx, source, "x", start, end)
	want := TrendCoverageEvidence{State: TrendCoverageMixed, FullReceipts: 1, PartialReceipts: 1, IncompleteReceipts: 4}
	if err != nil || got != want {
		t.Fatalf("got %+v (%v), want %+v", got, err, want)
	}
	got, err = s.QueryTrendCoverage(ctx, source, "missing", start, end)
	want = TrendCoverageEvidence{State: TrendCoverageNoEvidence}
	if err != nil || got != want {
		t.Fatalf("missing scope got %+v (%v), want %+v", got, err, want)
	}
	got, err = s.QueryTrendCoverage(ctx, source, "other", start, end)
	want = TrendCoverageEvidence{State: TrendCoverageFullReceiptsOnly, FullReceipts: 1}
	if err != nil || got != want {
		t.Fatalf("one full receipt got %+v (%v), want %+v", got, err, want)
	}
	got, err = s.QueryTrendCoverage(ctx, "trivy", "x", start, end)
	want = TrendCoverageEvidence{State: TrendCoverageIncompleteOnly, PartialReceipts: 1}
	if err != nil || got != want {
		t.Fatalf("partial only got %+v (%v), want %+v", got, err, want)
	}
}

func TestQueryTrendCoverageRejectsUnusableBoundsAndCorruptReceipts(t *testing.T) {
	s := New()
	t.Cleanup(func() { _ = s.Close() })
	ctx := context.Background()
	start := time.Date(2026, 12, 9, 1, 0, 0, 0, time.UTC)
	for _, q := range []struct {
		source, scope string
		end           time.Time
	}{
		{"unsupported", "x", start.Add(time.Hour)},
		{"dependabot", " x", start.Add(time.Hour)},
		{"dependabot", "x", start},
		{"dependabot", "x", start.Add(31*24*time.Hour + time.Nanosecond)},
	} {
		if got, err := s.QueryTrendCoverage(ctx, q.source, q.scope, start, q.end); err == nil || got != (TrendCoverageEvidence{}) {
			t.Fatalf("invalid input %+v yielded %+v (%v)", q, got, err)
		}
	}
	insertTrendCoverageRun(t, s.db, "corrupt", "dependabot", "x", start, start.Add(-time.Nanosecond), "success", "full")
	if got, err := s.QueryTrendCoverage(ctx, "dependabot", "x", start, start.Add(time.Hour)); err == nil || got != (TrendCoverageEvidence{}) {
		t.Fatalf("negative duration yielded %+v (%v)", got, err)
	}
}

func TestQueryTrendCoverageUsesScopeTimeIndexAndDiscardsTruncatedCounts(t *testing.T) {
	s := New()
	t.Cleanup(func() { _ = s.Close() })
	ctx := context.Background()
	const at = "2026-12-09T01:00:00Z"
	start, err := time.Parse(time.RFC3339Nano, at)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`WITH RECURSIVE seq(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM seq WHERE n < ?)
		INSERT INTO ingest_runs(id,connector,scope,started_at,finished_at,result,coverage,body_json)
		SELECT 'row-' || n,'dependabot','x',?,?,'success','full','{}' FROM seq`, maxTrendCoverageRows+1, at, at); err != nil {
		t.Fatal(err)
	}
	got, err := s.QueryTrendCoverage(ctx, "dependabot", "x", start, start.Add(time.Hour))
	if want := (TrendCoverageEvidence{State: TrendCoverageTruncated}); err != nil || got != want {
		t.Fatalf("got %+v (%v), want %+v", got, err, want)
	}
	plan := s.db.QueryRowContext(ctx, "EXPLAIN QUERY PLAN "+queryTrendCoverageSQL,
		"dependabot", "x", "2026-12-09T01:00:00.", "2026-12-09T02:00:00.", maxTrendCoverageRows+1)
	var id, parent, unused int
	var detail string
	if err := plan.Scan(&id, &parent, &unused, &detail); err != nil {
		t.Fatal(err)
	}
	for _, token := range []string{"ingest_runs_scope_lookup", "connector=?", "scope=?", "started_at>?", "started_at<?"} {
		if !strings.Contains(detail, token) {
			t.Fatalf("expected %s in %s", token, detail)
		}
	}
}

func insertTrendCoverageRun(t *testing.T, db *sql.DB, id, source, scope string, start, finish time.Time, result, coverage string) {
	t.Helper()
	var finished any
	if !finish.IsZero() {
		finished = finish.Format(time.RFC3339Nano)
	}
	if _, err := db.Exec(`INSERT INTO ingest_runs(id,connector,scope,started_at,finished_at,result,coverage,body_json)
		VALUES (?,?,?,?,?,?,?,'{}')`, id, source, scope, start.Format(time.RFC3339Nano), finished, result, coverage); err != nil {
		t.Fatal(err)
	}
}
