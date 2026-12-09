package store

import (
	"context"
	"testing"
	"time"
)

func TestTrendCoverageBoundaryCandidateBudget(t *testing.T) {
	second := time.Date(2026, 12, 9, 1, 0, 0, 0, time.UTC)
	start := second.Add(200 * time.Millisecond)
	end := second.Add(1800 * time.Millisecond)
	const outside = maxTrendCoverageRows + 1

	for _, tc := range []struct {
		name                  string
		before, after, inside int
		want                  TrendCoverageEvidence
	}{
		{"many before start one inside", outside, 0, 1, TrendCoverageEvidence{State: TrendCoverageFullReceiptsOnly, FullReceipts: 1}},
		{"at exclusive end no inside", 0, outside, 0, TrendCoverageEvidence{State: TrendCoverageNoEvidence}},
		{"crowded boundaries exact cap", outside, outside, maxTrendCoverageRows, TrendCoverageEvidence{State: TrendCoverageFullReceiptsOnly, FullReceipts: maxTrendCoverageRows}},
		{"within-window overflow is still truncated", 0, 0, outside, TrendCoverageEvidence{State: TrendCoverageTruncated}},
		{"very crowded boundaries fail closed", 4097, 0, 1, TrendCoverageEvidence{State: TrendCoverageTruncated}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			s := New()
			t.Cleanup(func() { _ = s.Close() })
			seed := func(key string, at time.Time, n int) {
				t.Helper()
				if n == 0 {
					return
				}
				raw := at.Format(time.RFC3339Nano)
				_, err := s.db.ExecContext(ctx, "WITH RECURSIVE seq(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM seq WHERE n < ?) INSERT INTO ingest_runs(id,connector,scope,started_at,finished_at,result,coverage,body_json) SELECT ? || n,'dependabot','fixture/repo',?,?,'success','full','{}' FROM seq",
					n, key, raw, raw)
				if err != nil {
					t.Fatal(err)
				}
			}
			seed("before-", start.Add(-time.Nanosecond), tc.before)
			seed("at-end-", end, tc.after)
			seed("inside-", start, tc.inside)
			got, err := s.QueryTrendCoverage(ctx, "dependabot", "fixture/repo", start, end)
			if err != nil || got != tc.want {
				t.Errorf("got %+v (%v), want %+v", got, err, tc.want)
			}
		})
	}
}

func TestTrendCoverageBoundaryCandidateBudgetRejectsNoncanonicalTime(t *testing.T) {
	ctx := context.Background()
	s := New()
	t.Cleanup(func() { _ = s.Close() })
	t0 := time.Date(2026, 12, 9, 1, 0, 0, 20, time.UTC)
	// RFC3339Nano parses the right instant, but this form is not a canonical
	// string emitted by the Store and must not be silently counted or ignored.
	if _, err := s.db.ExecContext(ctx, "INSERT INTO ingest_runs(id,connector,scope,started_at,finished_at,result,coverage,body_json) VALUES ('bad','dependabot','fixture/repo','2026-12-09T01:00:00.10Z','2026-12-09T01:00:00.2Z','success','full','{}')"); err != nil {
		t.Fatal(err)
	}
	got, err := s.QueryTrendCoverage(ctx, "dependabot", "fixture/repo", t0, t0.Add(time.Second))
	if err == nil || got != (TrendCoverageEvidence{}) {
		t.Fatalf("malformed stored timestamp produced %+v (%v)", got, err)
	}
}
