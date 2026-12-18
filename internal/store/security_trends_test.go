package store

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

func trendFixture(t *testing.T) (*Store, TrendQuery, string) {
	t.Helper()
	s := New()
	t.Cleanup(func() { _ = s.Close() })
	at := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	q := TrendQuery{Source: "github_code_scanning", Start: at, End: at.AddDate(0, 0, 3)}
	run, items := codeScanningImportFixture(t, "open", at, 110)
	if _, err := s.ImportSecurityFindings(t.Context(), run, items); err != nil {
		t.Fatal(err)
	}
	return s, q, items[0].Finding.ID
}

func TestSecurityTrendsUsesObservedEdgesAndNeverInfersFromGaps(t *testing.T) {
	s, q, id := trendFixture(t)
	for i, step := range []struct {
		state string
		when  time.Time
	}{
		{"fixed", q.Start.Add(24*time.Hour - time.Nanosecond)}, {"open", q.Start.Add(24 * time.Hour)},
		{"fixed", q.Start.Add(24 * time.Hour)}, {"open", q.End},
	} {
		run, items := codeScanningImportFixture(t, step.state, step.when, 111+i)
		for range 2 {
			if _, err := s.ImportSecurityFindings(t.Context(), run, items); err != nil {
				t.Fatal(err)
			}
		}
	}
	if _, err := s.db.Exec(`INSERT INTO events VALUES
    ('unlinked',?,'finding.source_status_changed',?,'2026-12-02T04:00:00Z','','','{"previous_source_status":"active","next_source_status":"resolved"}'),
    ('local',?,'finding.triage_status_changed',?,'2026-12-02T04:00:00Z','','','{}')`, id, q.Source, id, q.Source); err != nil {
		t.Fatal(err)
	}
	days, err := s.QuerySecurityTrends(t.Context(), q)
	if err != nil || len(days) != 3 {
		t.Fatalf("days=%+v err=%v", days, err)
	}
	a, b, c := days[0], days[1], days[2]
	if a.Observed != 1 || a.New != 1 || a.ObservedResolutions != 1 || a.Active != 0 || a.PartialReceipts != 2 ||
		b.Observed != 1 || b.New != 0 || b.ObservedReopens != 1 || b.ObservedResolutions != 0 || b.Unclassified != 2 || b.UnknownStatus != 1 ||
		c.Observed != 0 || c.ObservedResolutions != 0 || c.Scopes != 0 || c.InventoryState != "unknown" {
		t.Fatalf("unexpected source history: %+v", days)
	}
	q.AssetID = "00000000-0000-8000-8000-000000000002"
	days, err = s.QuerySecurityTrends(t.Context(), q)
	if err != nil || days[0].Observed != 0 || days[0].New != 0 || days[0].PartialReceipts != 2 {
		t.Fatalf("asset filter changed receipt population: %+v %v", days, err)
	}
}

func TestSecurityTrendsObservedAgeNeedsHistoricalStatus(t *testing.T) {
	s, q, _ := trendFixture(t)
	run, items := codeScanningImportFixture(t, "open", q.Start.AddDate(0, 0, 7), 125)
	if _, err := s.ImportSecurityFindings(t.Context(), run, items); err != nil {
		t.Fatal(err)
	}
	q.End = q.Start.AddDate(0, 0, 8)
	days, err := s.QuerySecurityTrends(t.Context(), q)
	if err != nil || days[0].Active != 1 || days[0].Aged != 0 || days[1].Active != 0 || days[7].Active != 1 || days[7].Aged != 1 || days[7].New != 0 {
		t.Fatalf("observed age: %+v %v", days, err)
	}
	if _, err := s.db.Exec("UPDATE observations SET body_json='{}'"); err != nil {
		t.Fatal(err)
	}
	days, err = s.QuerySecurityTrends(t.Context(), q)
	if err != nil || days[7].UnknownStatus != 1 || days[7].Aged != 0 || days[7].Active != 0 {
		t.Fatalf("legacy age: %+v %v", days, err)
	}
}

func TestSecurityTrendsLocalDeadlineAsOfUsesRevisions(t *testing.T) {
	s, q, id := trendFixture(t)
	change := InvestigationChange{Action: "create", Actor: "a", Reason: "b", Findings: []string{id}, Name: "private", Owner: "team", Due: q.End}
	c, err := s.RecordInvestigation(t.Context(), change, q.Start.Add(-48*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	update := InvestigationChange{Action: "update", ID: c.ID, Revision: 1, Actor: "a", Reason: "b", Due: q.Start.Add(25 * time.Hour)}
	if _, err := s.RecordInvestigation(t.Context(), update, q.Start.Add(24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	update.Revision, update.Status = 2, "closed"
	if _, err := s.RecordInvestigation(t.Context(), update, q.Start.Add(48*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RecordInvestigation(t.Context(), change, q.End); err != nil {
		t.Fatal(err)
	}
	days, err := s.QuerySecurityTrends(t.Context(), q)
	if err != nil || days[0].Open != 1 || days[0].OldestDays != 3 || days[0].Overdue != 0 || days[1].Open != 1 || days[1].Overdue != 1 ||
		days[2].Open != 0 || days[2].Closed != 1 || days[2].OnTime != 0 || days[2].MeanHours != 96 || days[2].ObservedResolutions != 0 {
		t.Fatalf("local history: %+v %v", days, err)
	}
}

func TestSecurityTrendsOnlyCountsBoundFullTargetsWithinOneVersion(t *testing.T) {
	s, q, _ := trendFixture(t)
	target := ConnectorTarget{Kind: "repository", Subject: "00000000-0000-8000-8000-000000000002", Scope: "example/repo"}
	inv := ConnectorInventory{Source: q.Source, Revision: 1, State: "complete", ValidFrom: q.Start, ValidUntil: q.Start.Add(36 * time.Hour), Targets: []ConnectorTarget{target}}
	if err := s.SaveConnectorInventory(t.Context(), inv); err != nil {
		t.Fatal(err)
	}
	for i := range 2 {
		run := fmt.Sprintf("00000000-0000-8000-8000-%012d", 201+i)
		insertTrendCoverageRun(t, s.db, run, q.Source, target.Scope, q.Start, q.Start, "success", "full")
		if err := s.RecordConnectorEvidence(t.Context(), ConnectorEvidence{Source: q.Source, Revision: 1, Target: target, RunID: run, ResultCount: new(0)}); err != nil {
			t.Fatal(err)
		}
	}
	insertTrendCoverageRun(t, s.db, "cross", q.Source, "another", q.Start, q.Start.Add(24*time.Hour), "success", "full")
	inv.Revision, inv.State, inv.Targets, inv.ValidFrom, inv.ValidUntil = 2, "known_empty", nil, q.Start.Add(48*time.Hour), q.End
	if err := s.SaveConnectorInventory(t.Context(), inv); err != nil {
		t.Fatal(err)
	}
	days, err := s.QuerySecurityTrends(t.Context(), q)
	if err != nil || days[0].Expected != 1 || days[0].Verified != 1 || days[0].Scopes != 2 || days[0].IncompleteReceipts != 1 || days[0].FullReceipts != 2 ||
		days[1].InventoryState != "unknown" || days[2].InventoryState != "known_empty" {
		t.Fatalf("coverage: %+v %v", days, err)
	}
}

func TestSecurityTrendsBoundedWindowAndRead(t *testing.T) {
	s, q, _ := trendFixture(t)
	for _, bad := range []TrendQuery{{Source: q.Source, Start: q.Start, End: q.Start}, {Source: q.Source, Start: q.Start, End: q.Start.AddDate(0, 0, 32)}, {Source: q.Source, Start: q.Start.Add(time.Nanosecond), End: q.End}, {Source: "other", Start: q.Start, End: q.End}} {
		if got, err := s.QuerySecurityTrends(t.Context(), bad); err == nil || got != nil {
			t.Fatalf("invalid query %+v: %+v %v", bad, got, err)
		}
	}
	s.mu.Lock()
	ctx, cancel := context.WithTimeout(t.Context(), 25*time.Millisecond)
	defer cancel()
	_, err := s.QuerySecurityTrends(ctx, q)
	s.mu.Unlock()
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("lock deadline: %v", err)
	}
	if _, err := s.db.Exec(`WITH RECURSIVE seq(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM seq WHERE n<?)
    INSERT INTO ingest_runs(id,connector,scope,started_at,result,coverage,body_json)
    SELECT 'run-'||n,?,'x','2026-12-01T06:00:00Z','running','unknown','{}' FROM seq`, maxTrendRuns, q.Source); err != nil {
		t.Fatal(err)
	}
	got, err := s.QuerySecurityTrends(t.Context(), q)
	if !errors.Is(err, ErrTrendLimit) || got != nil {
		t.Fatalf("partial read: %+v %v", got, err)
	}
}

func TestSecurityTrendQueryPlans(t *testing.T) {
	s, q, _ := trendFixture(t)
	for index, query := range map[string]string{"events_daily": trendEventsSQL, "observations_daily": trendObservationsSQL, "ingest_runs_daily": trendRunsSQL} {
		rows, err := s.db.Query("EXPLAIN QUERY PLAN "+query, q.Source, "2026-12-01", "2026-12-04", 100)
		if err != nil {
			t.Fatal(err)
		}
		var plan string
		for rows.Next() {
			var a, b, c int
			var detail string
			if err := rows.Scan(&a, &b, &c, &detail); err != nil {
				t.Fatal(err)
			}
			plan += detail + "\n"
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		if err := rows.Close(); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(plan, index) || !strings.Contains(plan, ">? AND") || strings.Contains(plan, "TEMP B-TREE") {
			t.Fatalf("expected range lookup via %s: %s", index, plan)
		}
		if index == "events_daily" && !strings.Contains(plan, "finding_id=?") {
			t.Fatalf("creation probe must seek by finding even in a dense batch: %s", plan)
		}
		t.Log(plan)
	}
}

func TestDailyCaseLimitKeepsIndependentSourceHistory(t *testing.T) {
	s, q, _ := trendFixture(t)
	if _, err := s.db.Exec(`WITH RECURSIVE seq(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM seq WHERE n<?)
		INSERT INTO investigation_revisions SELECT 'case-'||n,1,
		'{"at":"2026-11-29T00:00:00Z","due":"2026-12-03T00:00:00Z","status":"new"}' FROM seq`, maxTrendRevisions+1); err != nil {
		t.Fatal(err)
	}
	days, err := s.QuerySecurityTrends(t.Context(), q)
	if err != nil || len(days) != 3 || days[0].New != 1 || !days[0].CasesTruncated || days[0].Open != 0 || days[2].Overdue != 0 {
		t.Fatalf("case overflow leaked partial counts or hid source data: %+v %v", days, err)
	}
}

func TestDailyCaseClosureAtDeadlineAndBeforeDeadline(t *testing.T) {
	s, q, id := trendFixture(t)
	for _, offset := range []time.Duration{-time.Nanosecond, 0} {
		due := q.Start.Add(time.Hour)
		c, err := s.RecordInvestigation(t.Context(), InvestigationChange{Action: "create", Actor: "a", Reason: "b", Findings: []string{id}, Name: "case", Owner: "team", Due: due}, q.Start)
		if err != nil {
			t.Fatal(err)
		}
		_, err = s.RecordInvestigation(t.Context(), InvestigationChange{Action: "update", ID: c.ID, Revision: 1, Actor: "a", Reason: "b", Status: "closed"}, due.Add(offset))
		if err != nil {
			t.Fatal(err)
		}
	}
	days, err := s.QuerySecurityTrends(t.Context(), q)
	if err != nil || days[0].Closed != 2 || days[0].OnTime != 1 || days[0].Open != 0 || days[1].Closed != 0 {
		t.Fatalf("case SLA at boundary: %+v %v", days, err)
	}
}
