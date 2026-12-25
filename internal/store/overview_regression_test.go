package store

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/config"
)

func TestStoreLoggingDoesNotWaitOnDBLock(t *testing.T) {
	s := New()
	t.Cleanup(func() { _ = s.Close() })
	log := slog.New(NewStoreLogHandler(slog.NewTextHandler(io.Discard, nil), s))
	done := make(chan int, 1)
	// DB read failures are logged synchronously while this lock is held.
	s.mu.RLock()
	defer s.mu.RUnlock()
	go func() {
		log.Error("synthetic read failure")
		done <- len(s.ListLogs())
	}()
	select {
	case n := <-done:
		if n != 1 {
			t.Fatalf("logged %d records, want 1", n)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("logging waited on the DB lock")
	}
}

func TestSummaryDeadlineWhileWriterHoldsLock(t *testing.T) {
	s := New()
	t.Cleanup(func() { _ = s.Close() })
	at := time.Now().UTC()
	s.mu.Lock()
	defer s.mu.Unlock()
	done := make(chan error, 2)
	ctx, cancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
	defer cancel()
	go func() {
		_, err := s.QuerySecurityOverview(ctx, at)
		done <- err
	}()
	go func() {
		_, err := s.QueryConnectorStatusPage(ctx, ConnectorStatusQuery{AsOf: at, Limit: 5})
		done <- err
	}()
	for range 2 {
		select {
		case err := <-done:
			if !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("unexpected summary error: %v", err)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("summary ignored cancellation during writer contention")
		}
	}
}

func TestLargeOverviewUsesLatestObservationIndex(t *testing.T) {
	s := newSecurityQueryTestStore(t)
	insertSecurityQueryAsset(t, s, "asset", "demo/large")
	_, err := s.db.Exec(`WITH RECURSIVE seq(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM seq WHERE n<7000)
		INSERT INTO findings(id,category,asset_id,canonical_key,severity,triage_status,source_status,first_seen,last_seen,fingerprint,body_json)
		SELECT 'f-'||n,'vulnerability','asset','key-'||n,'low','new','active','2026-01-01T00:00:00Z','2026-01-01T00:00:00Z','hash','{}' FROM seq`)
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.db.Exec(`INSERT INTO observations(id,source,account,source_finding_id,finding_id,ingest_run_id,raw_ref,observed_at,fingerprint,body_json)
		SELECT 'z-'||id,'old','demo',id,id,'test-run','','2026-01-01T00:00:00Z','old','{}' FROM findings
		UNION ALL SELECT 'a-'||id,'new','demo',id,id,'test-run','','2026-01-01T00:00:00.000000001Z','new','{}' FROM findings`)
	if err != nil {
		t.Fatal(err)
	}
	rows, err := s.db.Query("EXPLAIN QUERY PLAN " + overviewSourcesSQL("findings"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var plan strings.Builder
	for rows.Next() {
		var id, parent, unused int
		var detail string
		if err := rows.Scan(&id, &parent, &unused, &detail); err != nil {
			t.Fatal(err)
		}
		plan.WriteString(detail)
		plan.WriteByte('\n')
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(plan.String(), "observations_latest_finding") {
		t.Fatalf("latest observation lookup lost its index:\n%s", plan.String())
	}
	ctx := WithFindingTargets(context.Background(), []config.Target{{Owner: "demo", Excludes: []string{"large"}}})
	view, err := s.QuerySecurityOverview(ctx, time.Now().UTC())
	if err != nil || view.Total != 7000 || len(view.Sources) != 1 || view.Sources[0].Source != "new" || view.Sources[0].Count != 7000 {
		t.Fatalf("latest source aggregate: %v %+v", err, view)
	}
}
