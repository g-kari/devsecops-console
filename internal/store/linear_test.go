package store

import (
	"context"
	"database/sql"
	"path/filepath"
	"strings"
	"testing"

	"github.com/g-kari/dependabot-alert-notice/internal/linear"
)

func TestLinearReservationChecksSnapshotAndSerializesAttempts(t *testing.T) {
	ctx := context.Background()
	s := New()
	t.Cleanup(func() { _ = s.Close() })
	s.SaveObserved(phase0Record())
	rows, err := s.QueryFindings(ctx)
	if err != nil || len(rows) != 1 {
		t.Fatalf("seed: %v", err)
	}
	f := rows[0]
	const actor = "00000000-0000-4000-8000-000000000001"
	team := linear.Team{ID: "00000000-0000-4000-8000-000000000002", Key: "APP"}
	approval := strings.Repeat("a", 64)
	stale := f
	stale.Title = "old"
	if _, err := s.ReserveLinear(ctx, stale, team, actor, approval); err == nil {
		t.Fatal("stale record accepted")
	}
	done := make(chan error, 2)
	for range 2 {
		go func() {
			_, err := s.ReserveLinear(ctx, f, team, actor, approval)
			done <- err
		}()
	}
	first, second := <-done, <-done
	if (first == nil) == (second == nil) {
		t.Fatalf("expected one reservation, got %v, %v", first, second)
	}
	links, err := s.LinearLinks(ctx, f.ID)
	if err != nil || len(links) != 1 || links[0].Issue.Identifier != "" {
		t.Fatalf("pending: %+v %v", links, err)
	}
	prior := links[0]
	receipt := prior.Issue
	receipt.Identifier, receipt.URL, receipt.State.Name = "APP-9", "https://linear.app/demo/issue/APP-9", "Todo"
	if err := s.RefreshLinear(ctx, f.ID, prior, receipt, actor); err != nil {
		t.Fatal(err)
	}
	if err := s.RefreshLinear(ctx, f.ID, prior, receipt, actor); err == nil {
		t.Fatal("accepted stale refresh")
	}
}

func TestOpenConsoleStoreDoesNotMigrateOrWriteOnPreview(t *testing.T) {
	path := filepath.Join(t.TempDir(), "unrelated.db")
	raw, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = raw.Close() })
	if _, err := raw.Exec("CREATE TABLE unrelated(id INTEGER)"); err != nil {
		t.Fatal(err)
	}
	if s, err := OpenConsoleStore(path, false); err == nil {
		_ = s.Close()
		t.Fatal("other application DB accepted")
	}
	var count int
	if err := raw.QueryRow("SELECT COUNT(*) FROM sqlite_master WHERE type='table'").Scan(&count); err != nil || count != 1 {
		t.Fatalf("unrelated DB was changed: %d %v", count, err)
	}

	path = filepath.Join(t.TempDir(), "console database.db")
	app, err := NewWithPath(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := app.Close(); err != nil {
		t.Fatal(err)
	}
	for _, ro := range []bool{true, false} {
		s, err := OpenConsoleStore(path, ro)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = s.Close() })
		if _, err := s.db.Exec("UPDATE linear_links SET revision=revision"); (err != nil) != ro {
			t.Fatalf("unexpected write result for readOnly=%t: %v", ro, err)
		}
	}
}
