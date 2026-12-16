package store

import (
	"context"
	"reflect"
	"testing"
	"time"
)

func investigationFixture(t *testing.T) (*Store, InvestigationChange, time.Time) {
	t.Helper()
	db := New()
	t.Cleanup(func() { _ = db.Close() })
	for i, repo := range []string{"frontend", "backend"} {
		rec := phase0Record()
		rec.Alert.Number += i
		rec.Alert.Repo = repo
		if !db.SaveObserved(rec) {
			t.Fatal("seed finding")
		}
	}
	findings, err := db.QueryFindings(context.Background())
	if err != nil || len(findings) != 2 {
		t.Fatalf("seeded findings=%d err=%v", len(findings), err)
	}
	at := time.Date(2026, 8, 1, 12, 0, 0, 0, time.UTC)
	return db, InvestigationChange{
		Action: "create", Name: "配備確認", Owner: "team-a", Reason: "同じ変更を確認", Actor: "local-user",
		Due: at.Add(time.Hour), Findings: []string{findings[0].ID, findings[1].ID},
	}, at
}

func TestInvestigationRollbackAndScope(t *testing.T) {
	db, create, at := investigationFixture(t)
	ctx := context.Background()
	first := create.Findings[0]
	for _, ids := range [][]string{nil, {first, first}, {first, "unknown"}} {
		invalid := create
		invalid.Findings = ids
		if _, err := db.RecordInvestigation(ctx, invalid, at); err == nil {
			t.Fatalf("accepted invalid membership %v", ids)
		}
	}
	current, err := db.CurrentInvestigations(ctx, "", 0)
	if err != nil || len(current) != 0 {
		t.Fatalf("partial case saved: %v err=%v", current, err)
	}
	saved, err := db.RecordInvestigation(ctx, create, at)
	if err != nil {
		t.Fatal(err)
	}
	if saved.ID == "" || saved.Revision != 1 || saved.Status != "new" {
		t.Fatalf("invalid new case: %+v", saved)
	}
	for _, statement := range []string{
		"UPDATE investigation_revisions SET body_json='{}'",
		"DELETE FROM investigation_revisions",
		"UPDATE investigation_members SET asset_id=asset_id",
		"DELETE FROM investigation_members",
	} {
		if _, err := db.db.ExecContext(ctx, statement); err == nil {
			t.Fatalf("history mutation accepted: %s", statement)
		}
	}
}

func TestInvestigationEditsKeepDeadlineAndFindings(t *testing.T) {
	db, create, at := investigationFixture(t)
	ctx := context.Background()
	before, err := db.QueryFindings(ctx)
	if err != nil {
		t.Fatal(err)
	}
	c, err := db.RecordInvestigation(ctx, create, at)
	if err != nil {
		t.Fatal(err)
	}
	update := InvestigationChange{
		Action: "update", Actor: "user-b", Reason: "引継ぎ", ID: c.ID, Revision: 1,
		Owner: "team-b", Status: "in_progress", Next: "配備台帳を確認", Due: c.Due.Add(time.Hour),
	}
	if _, err := db.RecordInvestigation(ctx, update, at); err == nil {
		t.Fatal("extended the deadline")
	}
	update.Due = c.Due.Add(-time.Minute)
	working, err := db.RecordInvestigation(ctx, update, at)
	if err != nil || working.Revision != 2 || working.Owner != "team-b" || !working.Due.Equal(update.Due) {
		t.Fatalf("working=%+v err=%v", working, err)
	}
	if _, err := db.RecordInvestigation(ctx, update, at); err == nil {
		t.Fatal("accepted a stale revision")
	}
	closed, err := db.RecordInvestigation(ctx, InvestigationChange{
		Action: "update", Actor: "user-c", Reason: "確認終了", ID: c.ID, Status: "closed", Revision: 2,
	}, c.Due)
	if err != nil || closed.Overdue(c.Due) || closed.Status != "closed" {
		t.Fatalf("closed=%+v err=%v", closed, err)
	}
	history, err := db.InvestigationHistory(ctx, c.ID, 3)
	if err != nil || len(history) != 2 || history[0].Actor != update.Actor || history[1].Owner != create.Owner {
		t.Fatalf("unexpected case history: %+v err=%v", history, err)
	}
	after, err := db.QueryFindings(ctx)
	if err != nil || !reflect.DeepEqual(before, after) {
		t.Fatalf("changed source records: %+v err=%v", after, err)
	}
	for _, f := range after {
		events, err := db.QueryEvents(ctx, f.ID)
		if err != nil || len(events) != 1 {
			t.Fatalf("changed finding events: %+v err=%v", events, err)
		}
	}
}

func TestInvestigationExceptionsAreScopedAndNeverPauseDeadlines(t *testing.T) {
	db, create, at := investigationFixture(t)
	ctx := context.Background()
	c, err := db.RecordInvestigation(ctx, create, at)
	if err != nil {
		t.Fatal(err)
	}
	change := InvestigationChange{
		Action: "exception", ID: c.ID, Revision: 1, Actor: "operator", Reason: "決裁記録を参照",
		Target: "unknown", Until: c.Due.Add(time.Hour), Approver: "reviewer", Control: "代替手順", Review: "次回配備",
	}
	if _, err := db.RecordInvestigation(ctx, change, at); err == nil {
		t.Fatal("accepted out-of-scope exception")
	}
	change.Target = c.Findings[0]
	if _, err := db.RecordInvestigation(ctx, change, at); err == nil {
		t.Fatal("accepted exception without evidence")
	}
	change.Evidence = "approval-record-1"
	if _, err := db.RecordInvestigation(ctx, change, at); err != nil {
		t.Fatal(err)
	}
	change.Revision = 2
	if _, err := db.RecordInvestigation(ctx, change, at); err == nil {
		t.Fatal("overwrote an active exception")
	}
	check := func(id string, when time.Time, want string, overdue bool) {
		t.Helper()
		rows, err := db.FindingInvestigations(ctx, id, when)
		if err != nil || len(rows) != 1 || rows[0].Exception != want || rows[0].Overdue != overdue {
			t.Fatalf("id=%s at=%s want=%q overdue=%t got=%+v err=%v", id, when, want, overdue, rows, err)
		}
	}
	check(change.Target, at, "in_period", false)
	check(change.Target, c.Due, "in_period", true)
	check(c.Findings[1], c.Due, "", true)
	check(change.Target, change.Until, "expired", true)
	_, err = db.RecordInvestigation(ctx, InvestigationChange{
		Action: "revoke", ID: c.ID, Revision: 2, Actor: "operator", Reason: "撤回済み", Target: change.Target,
	}, c.Due)
	if err != nil {
		t.Fatal(err)
	}
	check(change.Target, c.Due, "revoked", true)
	history, err := db.InvestigationHistory(ctx, c.ID, 0)
	if err != nil || len(history) != 3 || history[1].Exceptions[change.Target].State(c.Due) != "in_period" {
		t.Fatalf("lost exception history: %+v err=%v", history, err)
	}
}
