package store

import (
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func TestSecurityTrendsSeparateDependabotAttemptsFromInternalReceipts(t *testing.T) {
	s := New()
	t.Cleanup(func() { _ = s.Close() })
	ctx := t.Context()
	for number := 1; number <= 3; number++ {
		saveTestAlert(s, "org", "repo", number)
	}
	// Start after the day on which the legacy alert fixtures were saved.
	start := time.Now().UTC().Truncate(trendDay).Add(trendDay)
	q := TrendQuery{Source: "dependabot", Start: start, End: start.Add(2 * trendDay)}
	run, err := s.StartDependabotIngestRun(ctx, "org/repo", start, [32]byte{1})
	if err != nil {
		t.Fatal(err)
	}
	removed, err := s.ResolveMissingAlerts(ctx, "org", "repo", nil, start.Add(time.Second))
	if err != nil || len(removed) != 3 {
		t.Fatalf("resolved %d, err=%v", len(removed), err)
	}
	if err := s.FinishIngestRun(ctx, run.ID, "success", "full", "", start.Add(2*time.Second)); err != nil {
		t.Fatal(err)
	}
	owner, err := s.StartIngestRun(ctx, "dependabot", "org", start.Add(trendDay))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.FinishIngestRun(ctx, owner.ID, "partial", "partial", "incomplete_coverage", start.Add(2*trendDay-time.Nanosecond)); err != nil {
		t.Fatal(err)
	}
	days, err := s.QuerySecurityTrends(ctx, q)
	if err != nil {
		t.Fatal(err)
	}
	if d := days[0]; d.Scopes != 1 || d.FullReceipts != 1 || d.PartialReceipts != 0 || d.IncompleteReceipts != 0 ||
		d.ObservedResolutions != 3 || d.State != TrendCoverageFullReceiptsOnly || d.InternalReceipts != 3 || d.UnknownReceipts != 0 {
		t.Errorf("one complete fetch resolving three findings: %+v", d)
	}
	if d := days[1]; d.Scopes != 1 || d.FullReceipts != 0 || d.PartialReceipts != 1 || d.IncompleteReceipts != 0 {
		t.Errorf("one partial owner fetch: %+v", d)
	}
}

func TestSecurityTrendsOriginWriteFailureRollsBackReceipt(t *testing.T) {
	s := New()
	t.Cleanup(func() { _ = s.Close() })
	saveTestAlert(s, "org", "repo", 1)
	if _, err := s.db.Exec(`CREATE TRIGGER reject_origin BEFORE INSERT ON dependabot_run_origins
		BEGIN SELECT RAISE(ABORT,'synthetic failure'); END`); err != nil {
		t.Fatal(err)
	}
	at := time.Now().UTC().Add(time.Hour)
	if _, err := s.StartIngestRun(t.Context(), "dependabot", "org", at); err == nil {
		t.Fatal("unmarked attempt committed")
	}
	if _, err := s.ResolveMissingAlerts(t.Context(), "org", "repo", nil, at); err == nil {
		t.Fatal("unmarked projection committed")
	}
	runs, err := s.QueryIngestRuns(t.Context())
	if err != nil || len(runs) != 1 || !s.HasByKey("org", "repo", 1) {
		t.Fatalf("expected only the initial open alert and its receipt: %+v %v", runs, err)
	}
}

func TestSecurityTrendsReceiptBoundariesAndUnknownOrigins(t *testing.T) {
	path := filepath.Join(t.TempDir(), "origins.sqlite")
	s, err := NewWithPath(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	start := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	q := TrendQuery{Source: "dependabot", Start: start, End: start.Add(2 * trendDay)}
	for _, r := range []struct {
		result, coverage string
		offset           time.Duration
	}{
		{"partial", "partial", trendDay},
		{"partial", "unknown", time.Second},
		{"failed", "partial", time.Second},
		{"success", "partial", 0},
	} {
		run, err := s.StartIngestRun(t.Context(), q.Source, "org", start)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.FinishIngestRun(t.Context(), run.ID, r.result, r.coverage, "", start.Add(r.offset)); err != nil {
			t.Fatal(err)
		}
	}
	// This has the same timestamps, result and coverage as both a legitimate
	// partial fetch and a synthetic projection. Never infer its origin.
	at := start.Add(trendDay)
	insertTrendCoverageRun(t, s.db, "legacy", q.Source, "org/repo", at, at, "success", "partial")
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = NewWithPath(path)
	if err != nil {
		t.Fatal(err)
	}
	days, err := s.QuerySecurityTrends(t.Context(), q)
	if err != nil {
		t.Fatal(err)
	}
	if d := days[0]; d.PartialReceipts != 1 || d.IncompleteReceipts != 3 || d.Scopes != 1 {
		t.Errorf("same-day partial boundary: %+v", d)
	}
	if d := days[1]; d.Scopes != 0 || d.State != TrendCoverageNoEvidence || d.UnknownReceipts != 1 || d.InternalReceipts != 0 {
		t.Errorf("legacy record counted as a fetch: %+v", d)
	}
}

func TestSecurityTrendsOrphanEventsCountAgainstPreJoinLimit(t *testing.T) {
	s := New()
	t.Cleanup(func() { _ = s.Close() })
	start := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	q := TrendQuery{Source: "dependabot", Start: start, End: start.Add(trendDay)}
	seedSourceTrendEvents(t, s, "prior", "finding.created", q.Source, start.Add(-time.Nanosecond), 1)
	seedSourceTrendEvents(t, s, "later", "finding.created", q.Source, q.End, 1)
	seedSourceTrendEvents(t, s, "different", "finding.created", "trivy", start, 1)
	seedSourceTrendEvents(t, s, "local", "finding.triage_status_changed", q.Source, start, 1)
	seedSourceTrendEvents(t, s, "missing", "finding.source_status_changed", q.Source, start, maxTrendEvents)
	days, err := s.QuerySecurityTrends(t.Context(), q)
	if err != nil || len(days) != 1 || days[0].Unclassified != maxTrendEvents || days[0].MissingReferences != maxTrendEvents ||
		days[0].Observed != 0 || days[0].ObservedResolutions != 0 {
		t.Errorf("orphan event budget undercounted: %+v %v", days, err)
	}
	seedSourceTrendEvents(t, s, "extra", "finding.created", q.Source, q.End.Add(-time.Nanosecond), 1)
	q.AssetID = "00000000-0000-8000-8000-000000000002"
	days, err = s.QuerySecurityTrends(t.Context(), q)
	if !errors.Is(err, ErrTrendLimit) || days != nil {
		t.Fatalf("expected orphan overflow without counts: %+v %v", days, err)
	}
}

func TestSecurityTrendsLateObservationDoesNotInventTransitions(t *testing.T) {
	s, q, _ := trendFixture(t)
	// The latest recorded state is fixed. The two older deliveries arrive
	// in reverse order. Only their observed day and latest clock matter.
	for i, step := range []struct {
		state string
		when  time.Time
	}{
		{"fixed", q.Start.Add(2 * trendDay)},
		{"open", q.Start.Add(trendDay + time.Nanosecond)},
		{"fixed", q.Start.Add(trendDay)},
	} {
		run, items := codeScanningImportFixture(t, step.state, step.when, 300+i)
		if _, err := s.ImportSecurityFindings(t.Context(), run, items); err != nil {
			t.Fatal(err)
		}
	}
	days, err := s.QuerySecurityTrends(t.Context(), q)
	if err != nil {
		t.Fatal(err)
	}
	if d := days[1]; d.Observed != 1 || d.Active != 1 || d.New != 0 || d.ObservedResolutions != 0 || d.ObservedReopens != 0 || d.UnknownStatus != 0 {
		t.Fatalf("late observations: %+v", d)
	}
	if d := days[2]; d.Active != 0 || d.ObservedResolutions != 1 || d.ObservedReopens != 0 {
		t.Fatalf("later event modified by stale delivery: %+v", d)
	}
}
