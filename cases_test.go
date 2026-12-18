package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"path/filepath"
	"testing"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/model"
	"github.com/g-kari/dependabot-alert-notice/internal/store"
)

func seedCaseDB(t *testing.T, path string) string {
	t.Helper()
	db, err := store.NewWithPath(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	at := time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC)
	if !db.SaveObserved(&model.AlertRecord{Alert: model.Alert{
		Owner: "example", Repo: "demo", Number: 1, PackageName: "example", CreatedAt: at,
		CVEID: "CVE-2099-0001", Severity: model.SeverityHigh,
	}, NotifiedAt: at}) {
		t.Fatal("unable to seed case database")
	}
	findings, err := db.QueryFindings(context.Background())
	if err != nil || len(findings) != 1 {
		t.Fatalf("seeded findings=%v err=%v", findings, err)
	}
	return findings[0].ID
}

func TestCaseCLIPersistsRevisionsAndRejectsStaleEdits(t *testing.T) {
	path := filepath.Join(t.TempDir(), "console.db")
	id := seedCaseDB(t, path)
	var out bytes.Buffer
	create := []string{"create", "--db", path, "--name", "確認", "--owner", "team-a", "--findings", id,
		"--due", "2001-01-01T12:00:00+09:00", "--reason", "台帳から移行"}
	if err := runCaseCLI(create, &out); err != nil {
		t.Fatal(err)
	}
	var c caseView
	if err := json.Unmarshal(out.Bytes(), &c); err != nil || c.ID == "" || !c.Overdue || c.Actor == "" {
		t.Fatalf("create result=%s err=%v", out.String(), err)
	}
	update := []string{"update", "--db", path, "--id", c.ID, "--revision", "1", "--status", "in_progress", "--reason", "着手"}
	if err := runCaseCLI(update, io.Discard); err != nil {
		t.Fatal(err)
	}
	if err := runCaseCLI(update, io.Discard); err == nil {
		t.Fatal("stale revision accepted")
	}
	out.Reset()
	if err := runCaseCLI([]string{"show", "--id", c.ID, "--db", path}, &out); err != nil {
		t.Fatal(err)
	}
	var history []store.Investigation
	if err := json.Unmarshal(out.Bytes(), &history); err != nil || len(history) != 2 || history[0].Status != "in_progress" {
		t.Fatalf("history=%s err=%v", out.String(), err)
	}
	out.Reset()
	if err := runCaseCLI([]string{"list", "--db", path, "--finding", id}, &out); err != nil {
		t.Fatal(err)
	}
	var current []caseView
	if err := json.Unmarshal(out.Bytes(), &current); err != nil || len(current) != 1 || current[0].Revision != 2 {
		t.Fatalf("current=%s err=%v", out.String(), err)
	}
}
