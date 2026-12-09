package main

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/config"
	"github.com/g-kari/dependabot-alert-notice/internal/github"
	"github.com/g-kari/dependabot-alert-notice/internal/policy"
	"github.com/g-kari/dependabot-alert-notice/internal/queue"
	"github.com/g-kari/dependabot-alert-notice/internal/store"
)

type k285AttemptStampCapture struct {
	*ingestionFetchClient
	captured string
}

func (c *k285AttemptStampCapture) WithConfig(cfg config.Config) (github.Client, error) {
	c.captured = cfg.FetchMinSeverity
	return c.ingestionFetchClient, nil
}

func TestK285AttemptStampUsesAppliedSettingsAndSurvivesReopen(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "evidence.sqlite")
	db, err := store.NewWithPath(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if db != nil {
			_ = db.Close()
		}
	}()
	now := time.Now().UTC()
	legacy, err := db.StartIngestRun(ctx, "dependabot", "fixture/alpha", now.Add(-time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if err := db.FinishIngestRun(ctx, legacy.ID, "success", "full", "", now.Add(-30*time.Second)); err != nil {
		t.Fatal(err)
	}

	target := config.Target{Owner: "fixture", Repo: "alpha"}
	applied := config.Config{ConfigRevision: 17, Targets: []config.Target{target}, FetchMinSeverity: "high", GhPath: "/fixture/never-retained"}
	p := policy.NewGuard(func() (config.Snapshot, error) {
		c, err := config.Clone(applied)
		return config.Snapshot{Revision: c.ConfigRevision, Config: c}, err
	})
	var runningID string
	c := &k285AttemptStampCapture{ingestionFetchClient: &ingestionFetchClient{
		result: github.FetchResult{CompleteRepos: []string{"fixture/alpha"}},
		during: func() {
			runningID = runningIngestionID(t, db, "fixture/alpha")
			unlock, err := p.LockUpdate(ctx)
			if err != nil {
				t.Fatal(err)
			}
			applied.FetchMinSeverity = "low" // revision deliberately remains unchanged
			unlock()
		},
	}}
	job := queue.Job{Type: queue.JobFetchAlerts, Payload: target}
	if err := makeFetchHandler(nil, c, db, queue.New(4, 1), nil, nil, p)(ctx, job); err != nil {
		t.Fatal(err)
	}
	after := ingestionByID(t, db, runningID)
	if c.captured != "high" || after.Coverage != "partial" || after.Error != "filtered_scope" || after.FinishedAt == nil {
		t.Fatalf("client=%q coverage=%q code=%q finished=%v", c.captured, after.Coverage, after.Error, after.FinishedAt)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	db = nil
	reopened, err := store.NewWithPath(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = reopened.Close() }()
	// Observe the persisted relation directly, before designing a public reader.
	sqlite, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sqlite.Close() }()
	var fingerprint string
	if err := sqlite.QueryRowContext(ctx, "SELECT fingerprint FROM dependabot_attempt_scope WHERE ingest_run_id=?", runningID).Scan(&fingerprint); err != nil {
		t.Fatal(err)
	}
	expectedHigh := fixtureExpectedK285Scope()
	if fingerprint != expectedHigh {
		t.Fatalf("fingerprint=%q want high start=%q, not the live low filter", fingerprint, expectedHigh)
	}
	err = sqlite.QueryRowContext(ctx, "SELECT fingerprint FROM dependabot_attempt_scope WHERE ingest_run_id=?", legacy.ID).Scan(&fingerprint)
	if !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("old run must remain unknown: %v", err)
	}
	if got := ingestionByID(t, reopened, legacy.ID); got.Coverage != "full" || got.Result != "success" {
		t.Fatalf("legacy receipt was changed: %+v", got)
	}
}

func fixtureExpectedK285Scope() string {
	return "8fb75d27ae5827764d2580754ba027e0764c856fac1ac1ff15fff74bd30910b8"
}

func TestK285AttemptStampFailureDoesNotContactMock(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "evidence.sqlite")
	db, err := store.NewWithPath(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	sqlite, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sqlite.Close() }()
	if _, err := sqlite.ExecContext(ctx, "CREATE TRIGGER stop_attempt_stamp BEFORE INSERT ON dependabot_attempt_scope BEGIN SELECT raise(ABORT,'fixture storage failure'); END"); err != nil {
		t.Fatal(err)
	}
	target := config.Target{Owner: "fixture", Repo: "alpha"}
	cfg := &config.Config{Targets: []config.Target{target}, FetchMinSeverity: "low"}
	client := &k285AttemptStampCapture{ingestionFetchClient: &ingestionFetchClient{
		during: func() { t.Error("mock fetch called after receipt write failed") },
	}}
	err = makeFetchHandler(cfg, client, db, queue.New(4, 1), nil, nil)(ctx, queue.Job{Type: queue.JobFetchAlerts, Payload: target})
	if err == nil || !strings.Contains(err.Error(), "fixture storage failure") {
		t.Fatalf("failed evidence write did not fail the attempt start: %v", err)
	}
	for _, table := range []string{"ingest_runs", "dependabot_attempt_scope"} {
		var n int
		if err := sqlite.QueryRow("SELECT count(*) FROM " + table).Scan(&n); err != nil || n != 0 {
			t.Fatalf("%s left partial rows: count=%d err=%v", table, n, err)
		}
	}
}

func TestK285AttemptStampMigratesOldDBWithoutBackfill(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "before-scope-migration.sqlite")
	baseline, err := store.NewWithPath(path)
	if err != nil {
		t.Fatal(err)
	}
	at := time.Now().UTC()
	old, err := baseline.StartIngestRun(ctx, "dependabot", "fixture/alpha", at)
	if err != nil {
		_ = baseline.Close()
		t.Fatal(err)
	}
	if err := baseline.Close(); err != nil {
		t.Fatal(err)
	}
	q, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = q.Close() }()
	// Remove the new, empty table only in the test fixture to obtain the old schema.
	if _, err := q.ExecContext(ctx, "DROP TABLE dependabot_attempt_scope"); err != nil {
		t.Fatal(err)
	}
	db, err := store.NewWithPath(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	cfg := &config.Config{Targets: []config.Target{{Owner: "fixture", Repo: "alpha"}}}
	legacy := &ingestionFetchClient{result: github.FetchResult{CompleteRepos: []string{"fixture/alpha"}}} // deliberately has no WithConfig
	handler := makeFetchHandler(cfg, legacy, db, queue.New(4, 1), nil, nil)
	if err := handler(ctx, queue.Job{Type: queue.JobFetchAlerts, Payload: cfg.Targets[0]}); err != nil {
		t.Fatal(err)
	}
	for table, want := range map[string]int{"ingest_runs": 2, "dependabot_attempt_scope": 0} {
		var n int
		if err := q.QueryRow("SELECT count(*) FROM " + table).Scan(&n); err != nil || n != want {
			t.Fatalf("%s count=%d want=%d err=%v", table, n, want, err)
		}
	}
	var result string
	var finished sql.NullString
	if err := q.QueryRowContext(ctx, "SELECT result,finished_at FROM ingest_runs WHERE id=?", old.ID).Scan(&result, &finished); err != nil || result != "running" || finished.Valid {
		t.Fatalf("legacy attempt changed: result=%q finished=%v err=%v", result, finished, err)
	}
}
