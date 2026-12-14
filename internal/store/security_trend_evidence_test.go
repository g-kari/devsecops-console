package store

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestQuerySourceTrendEvidenceUsesHalfOpenWindow(t *testing.T) {
	s := New()
	t.Cleanup(func() { _ = s.Close() })
	ctx := context.Background()
	at := time.Date(2026, 12, 9, 1, 0, 0, 0, time.UTC)
	init, rows := codeScanningImportFixture(t, "open", at, 710)
	id, source := rows[0].Finding.ID, rows[0].Observation.Source
	if _, err := s.ImportSecurityFindings(ctx, init, rows); err != nil {
		t.Fatal(err)
	}
	in := []struct {
		state string
		nano  time.Duration
	}{
		{"fixed", time.Second + time.Nanosecond},
		{"open", 2 * time.Second},
		{"fixed", 2 * time.Second}, // same timestamp: direction was not recorded
		{"open", 3 * time.Second},  // excluded at the upper endpoint
	}
	for i, step := range in {
		run, values := codeScanningImportFixture(t, step.state, at.Add(step.nano), 711+i)
		if _, err := s.ImportSecurityFindings(ctx, run, values); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.db.Exec(`INSERT INTO events VALUES
      ('legacy-event',?,'finding.source_status_changed',?,'2026-12-09T01:00:01Z','','','{}'),
      ('triage-change',?,'finding.triage_status_changed',?,'2026-12-09T01:00:02.5Z','','','{}'),
      ('other-source',?,'finding.source_status_changed','other','2026-12-09T01:00:02.5Z','','','{}'),
      ('unlinked',?,'finding.source_status_changed',?,'2026-12-09T01:00:02.5Z','','','{"previous_source_status":"resolved","next_source_status":"active","observation_id":"missing","ingest_run_id":"missing"}')`,
		id, source, id, source, id, id, source); err != nil {
		t.Fatal(err)
	}
	count, err := s.QuerySourceTrendEvidence(ctx, id, source, at.Add(time.Second), at.Add(3*time.Second))
	if want := (SourceTrendEvidence{ObservedResolutions: 1, ObservedReopens: 1, Unclassified: 3}); err != nil || count != want {
		t.Fatalf("got %+v (%v), want %+v", count, err, want)
	}
	// A whole-second timestamp sorts after its fractional children in SQLite.
	count, err = s.QuerySourceTrendEvidence(ctx, id, source, at.Add(time.Second+time.Nanosecond), at.Add(2*time.Second))
	if want := (SourceTrendEvidence{ObservedResolutions: 1}); err != nil || count != want {
		t.Fatalf("fractional range got %+v (%v), want %+v", count, err, want)
	}
	if got, err := s.QuerySourceTrendEvidence(ctx, id, source, at, at); err == nil || got != (SourceTrendEvidence{}) {
		t.Fatalf("invalid window: %+v %v", got, err)
	}
	if got, err := s.QuerySourceTrendEvidence(ctx, id, source, at.Add(-time.Hour), at.Add(-time.Minute)); err != nil || got != (SourceTrendEvidence{}) {
		t.Fatalf("empty history: %+v %v", got, err)
	}
}

func TestQuerySourceTrendEvidenceOverflowHasNoPartialCounts(t *testing.T) {
	s := New()
	t.Cleanup(func() { _ = s.Close() })
	start := time.Date(2026, 12, 9, 1, 0, 0, 0, time.UTC)
	if _, err := s.db.Exec(`WITH RECURSIVE nums(n) AS (
      SELECT 1 UNION ALL SELECT n+1 FROM nums WHERE n < ?
    ) INSERT INTO events SELECT 'row-' || n,'finding','finding.source_status_changed','source',
      '2026-12-09T01:00:00Z','','','{}' FROM nums`, maxSourceTrendEvidenceRows+1); err != nil {
		t.Fatal(err)
	}
	got, err := s.QuerySourceTrendEvidence(context.Background(), "finding", "source", start, start.Add(time.Hour))
	if want := (SourceTrendEvidence{Truncated: true}); err != nil || got != want {
		t.Fatalf("overflow got %+v (%v), want %+v", got, err, want)
	}
}

func TestQuerySourceTrendEvidenceUsesSourceActorTimeIndex(t *testing.T) {
	s := New()
	t.Cleanup(func() { _ = s.Close() })
	rows, err := s.db.Query("EXPLAIN QUERY PLAN "+querySourceTrendEvidenceSQL,
		"finding", "source", "2026-12-09T01:00:00.", "2026-12-09T02:00:00.", maxSourceTrendEvidenceRows+1)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	indexed := false
	for rows.Next() {
		var id, parent, unused int
		var detail string
		if err := rows.Scan(&id, &parent, &unused, &detail); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(detail, "events_source_trend_lookup") && strings.Contains(detail, "entity_id=?") && strings.Contains(detail, "actor=?") && strings.Contains(detail, "timestamp>?") && strings.Contains(detail, "timestamp<?") {
			indexed = true
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if !indexed {
		t.Fatal("expected finding, reporting source and timestamp range lookup")
	}
}
