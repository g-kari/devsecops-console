package store

import (
	"context"
	"crypto/sha256"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestDependabotTrendCoverageSeparatesAttribution(t *testing.T) {
	ctx := context.Background()
	s := New()
	t.Cleanup(func() { _ = s.Close() })
	begin := time.Date(2026, 12, 10, 2, 0, 0, 0, time.UTC).Add(250 * time.Millisecond)
	end := begin.Add(2 * time.Minute)
	const scope = "example/repo"
	known := sha256.Sum256([]byte("fixture-broad-settings"))
	stale := sha256.Sum256([]byte("fixture-narrow-settings"))
	window := &DependabotTrendWindow{Scope: scope, Fingerprint: known, ValidFrom: begin, ValidUntil: end}

	write := func(scope string, at, finished time.Time, stamp *[sha256.Size]byte, coverage string) {
		t.Helper()
		var id string
		if stamp == nil {
			run, err := s.StartIngestRun(ctx, "dependabot", scope, at)
			if err != nil {
				t.Fatal(err)
			}
			id = run.ID
		} else {
			run, err := s.StartDependabotIngestRun(ctx, scope, at, *stamp)
			if err != nil {
				t.Fatal(err)
			}
			id = run.ID
		}
		if !finished.IsZero() {
			if err := s.FinishIngestRun(ctx, id, "success", coverage, "", finished); err != nil {
				t.Fatal(err)
			}
		}
	}
	write(scope, begin, begin.Add(3*time.Second), &known, "full")
	write(scope, begin.Add(time.Second), begin.Add(3*time.Second), &stale, "full")
	write(scope, begin.Add(time.Second), begin.Add(3*time.Second), nil, "full")
	write(scope, begin.Add(2*time.Second), begin.Add(3*time.Second), &known, "partial")
	write(scope, begin.Add(3*time.Second), end, &known, "full")
	write(scope, begin.Add(4*time.Second), time.Time{}, &known, "unknown")
	write(scope, begin.Add(-time.Nanosecond), begin, &known, "full")
	write(scope, end, end, &known, "full")
	write("example/other", begin.Add(time.Second), begin.Add(2*time.Second), &known, "full")
	insertTrendCoverageRun(t, s.db, "other-source", "trivy", scope, begin, begin.Add(time.Second), "success", "full")

	ordinary, err := s.QueryTrendCoverage(ctx, "dependabot", scope, begin, end)
	if err != nil || ordinary.FullReceipts != 3 {
		t.Fatalf("ordinary scope-only result = %+v (%v)", ordinary, err)
	}
	got, err := s.QueryDependabotTrendCoverage(ctx, window, begin, end)
	want := DependabotTrendEvidence{
		WindowKnown:          true,
		Matching:             TrendCoverageEvidence{State: TrendCoverageMixed, FullReceipts: 1, PartialReceipts: 1, IncompleteReceipts: 2},
		UnattributedReceipts: 1, DifferentConfigReceipts: 1,
	}
	if err != nil || got != want {
		t.Fatalf("attributed coverage = %+v (%v), want %+v", got, err, want)
	}
	got, err = s.QueryDependabotTrendCoverage(ctx, window, begin.Add(time.Second), begin.Add(2*time.Second))
	want = DependabotTrendEvidence{
		WindowKnown: true, Matching: TrendCoverageEvidence{State: TrendCoverageNoEvidence},
		UnattributedReceipts: 1, DifferentConfigReceipts: 1,
	}
	if err != nil || got != want {
		t.Fatalf("nonmatching receipts falsely filled the interval: %+v (%v), want %+v", got, err, want)
	}
}

func TestDependabotTrendCoverageDoesNotInferWindowOrCounts(t *testing.T) {
	s := New()
	t.Cleanup(func() { _ = s.Close() })
	ctx := context.Background()
	start := time.Date(2026, 12, 10, 2, 0, 0, 0, time.UTC)
	end := start.Add(time.Hour)
	window := DependabotTrendWindow{
		Scope: "example/repo", Fingerprint: sha256.Sum256([]byte("fixture")), ValidFrom: start, ValidUntil: end,
	}
	late := window
	late.ValidFrom = start.Add(time.Nanosecond)
	early := window
	early.ValidUntil = end.Add(-time.Nanosecond)
	for _, i := range []*DependabotTrendWindow{nil, &late, &early} {
		v, err := s.QueryDependabotTrendCoverage(ctx, i, start, end)
		if err != nil || v != (DependabotTrendEvidence{}) {
			t.Fatalf("unknown window returned %+v (%v)", v, err)
		}
	}
	v, err := s.QueryDependabotTrendCoverage(ctx, &window, start, end)
	if want := (DependabotTrendEvidence{WindowKnown: true, Matching: TrendCoverageEvidence{State: TrendCoverageNoEvidence}}); err != nil || v != want {
		t.Fatalf("verified empty window returned %+v (%v), want %+v", v, err, want)
	}
	window.Fingerprint = [sha256.Size]byte{}
	v, err = s.QueryDependabotTrendCoverage(ctx, &window, start, end)
	if err == nil || v != (DependabotTrendEvidence{}) {
		t.Fatalf("invalid fingerprint returned %+v (%v)", v, err)
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err = s.QueryDependabotTrendCoverage(cancelled, nil, start, end); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled context returned %v", err)
	}
}

func TestDependabotTrendCoverageDiscardsResultsWhenUnstampedRowsExceedBudget(t *testing.T) {
	s := New()
	t.Cleanup(func() { _ = s.Close() })
	ctx := context.Background()
	start := time.Date(2026, 12, 10, 2, 0, 0, 0, time.UTC)
	end := start.Add(time.Hour)
	const scope = "example/repo"
	if _, err := s.db.Exec(`WITH RECURSIVE seq(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM seq WHERE n < ?)
		INSERT INTO ingest_runs(id,connector,scope,started_at,finished_at,result,coverage,body_json)
		SELECT 'legacy-' || n,'dependabot',?,?,?,'success','full','{}' FROM seq`,
		maxTrendCoverageRows+1, scope, start.Format(time.RFC3339Nano), start.Add(time.Second).Format(time.RFC3339Nano)); err != nil {
		t.Fatal(err)
	}
	w := &DependabotTrendWindow{
		Scope: scope, Fingerprint: sha256.Sum256([]byte("fixture")), ValidFrom: start, ValidUntil: end,
	}
	got, err := s.QueryDependabotTrendCoverage(ctx, w, start, end)
	want := DependabotTrendEvidence{WindowKnown: true, Matching: TrendCoverageEvidence{State: TrendCoverageTruncated}}
	if err != nil || got != want {
		t.Fatalf("truncated query returned %+v (%v), want %+v", got, err, want)
	}
}

func TestDependabotTrendCoverageQueryPlanUsesBothIndexes(t *testing.T) {
	s := New()
	t.Cleanup(func() { _ = s.Close() })
	rows, err := s.db.Query(`EXPLAIN QUERY PLAN `+queryAttributedTrendCoverageSQL,
		"dependabot", "example/repo", "2026-12-10T02:00:00.", "2026-12-10T02:02:00.", 1025)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var plans []string
	for rows.Next() {
		var id, parent, unused int
		var detail string
		if err := rows.Scan(&id, &parent, &unused, &detail); err != nil {
			t.Fatal(err)
		}
		plans = append(plans, detail)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	plan := strings.Join(plans, " | ")
	if !strings.Contains(plan, "ingest_runs_scope_lookup") ||
		!strings.Contains(plan, "sqlite_autoindex_dependabot_attempt_scope") ||
		!strings.Contains(plan, "LEFT-JOIN") {
		t.Fatalf("not using both indexes: %s", plan)
	}
}
