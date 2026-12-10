package store

import (
	"context"
	"path/filepath"
	"testing"
	"time"
)

func seedSourceTrendEvents(t *testing.T, s *Store, key, kind, actor string, at time.Time, count int) {
	t.Helper()
	if count == 0 {
		return
	}
	if _, err := s.db.Exec(`WITH RECURSIVE nums(n) AS (
      SELECT 1 UNION ALL SELECT n+1 FROM nums WHERE n < ?
    ) INSERT INTO events SELECT ? || '-' || n,'finding',?,?,?,'','','{}' FROM nums`,
		count, key, kind, actor, at.UTC().Format(time.RFC3339Nano)); err != nil {
		t.Fatal(err)
	}
}

func TestQuerySourceTrendEvidenceScopesItsRowBudget(t *testing.T) {
	const sourceStatus = "finding.source_status_changed"
	base := time.Date(2026, 12, 9, 1, 0, 0, 0, time.UTC)
	for _, tt := range []struct {
		name                       string
		startOffset, endOffset     time.Duration
		lowerOutside, upperOutside int
		target, otherActor, triage int
		want                       SourceTrendEvidence
	}{
		{"unrelated activity doesn't hide source evidence", 0, time.Second, 0, 0, 1, 4097, 4097, SourceTrendEvidence{Unclassified: 1}},
		{"unrelated activity doesn't turn empty into truncated", 0, time.Second, 0, 0, 0, 4097, 4097, SourceTrendEvidence{}},
		{"fractional edges don't hide source evidence", 300 * time.Millisecond, 800 * time.Millisecond, 1025, 1025, 1, 0, 0, SourceTrendEvidence{Unclassified: 1}},
		{"both budgets can be exactly full", 300 * time.Millisecond, 800 * time.Millisecond, 2048, 2048, 1024, 0, 0, SourceTrendEvidence{Unclassified: 1024}},
		{"a dense boundary still truncates without counts", 300 * time.Millisecond, 800 * time.Millisecond, 2048, 2049, 1, 0, 0, SourceTrendEvidence{Truncated: true}},
		{"too many actual source events still truncate", 0, time.Second, 0, 0, 1025, 4097, 0, SourceTrendEvidence{Truncated: true}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			s := New()
			t.Cleanup(func() { _ = s.Close() })
			seedSourceTrendEvents(t, s, "early", sourceStatus, "source", base.Add(100*time.Millisecond), tt.lowerOutside)
			seedSourceTrendEvents(t, s, "late", sourceStatus, "source", base.Add(800*time.Millisecond), tt.upperOutside)
			seedSourceTrendEvents(t, s, "other", sourceStatus, "other", base.Add(400*time.Millisecond), tt.otherActor)
			seedSourceTrendEvents(t, s, "triage", "finding.triage_status_changed", "source", base.Add(400*time.Millisecond), tt.triage)
			seedSourceTrendEvents(t, s, "wanted", sourceStatus, "source", base.Add(500*time.Millisecond), tt.target)
			got, err := s.QuerySourceTrendEvidence(context.Background(), "finding", "source", base.Add(tt.startOffset), base.Add(tt.endOffset))
			if err != nil || got != tt.want {
				t.Fatalf("got %+v (%v), want %+v", got, err, tt.want)
			}
		})
	}
}

func TestSourceTrendIndexUpgradePreservesExistingEvents(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.sqlite")
	base := time.Date(2026, 12, 9, 1, 0, 0, 0, time.UTC)
	s, err := NewWithPath(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`DROP INDEX IF EXISTS events_source_trend_lookup`); err != nil {
		_ = s.Close()
		t.Fatal(err)
	}
	seedSourceTrendEvents(t, s, "existing", "finding.source_status_changed", "source", base, 1)
	seedSourceTrendEvents(t, s, "triage", "finding.triage_status_changed", "source", base, 1)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}

	for i := 0; i < 2; i++ {
		s, err := NewWithPath(path)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = s.Close() })
		var indexCount, total int
		if err := s.db.QueryRow(`SELECT count(*) FROM pragma_index_list('events') WHERE name='events_source_trend_lookup' AND partial=1`).Scan(&indexCount); err != nil || indexCount != 1 {
			t.Fatalf("open %d: partial index count=%d, error=%v", i, indexCount, err)
		}
		if err := s.db.QueryRow(`SELECT count(*) FROM events`).Scan(&total); err != nil || total != 2 {
			t.Fatalf("open %d: events=%d, error=%v", i, total, err)
		}
		got, err := s.QuerySourceTrendEvidence(context.Background(), "finding", "source", base, base.Add(time.Second))
		if err != nil || got != (SourceTrendEvidence{Unclassified: 1}) {
			t.Fatalf("open %d: got %+v (%v)", i, got, err)
		}
		if _, err := s.db.Exec(`UPDATE events SET actor='replacement' WHERE id='existing-1'`); err == nil {
			t.Fatal("existing append-only trigger no longer protects events")
		}
	}
}
