package main

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/linear"
	"github.com/g-kari/dependabot-alert-notice/internal/model"
	"github.com/g-kari/dependabot-alert-notice/internal/store"
)

const (
	linearActorID = "00000000-0000-4000-8000-000000000001"
	linearTeamID  = "00000000-0000-4000-8000-000000000002"
	otherTeamID   = "00000000-0000-4000-8000-000000000003"
)

type linearFake struct {
	destinations int
	created      int
	lost         bool
	saved        linear.Issue
}

func (a *linearFake) Destination(_ context.Context, team string) (string, linear.Team, error) {
	a.destinations++
	return linearActorID, linear.Team{ID: team, Key: "DEV"}, nil
}

func TestLinearCheckNeedsNoDBOrFindingAndNeverCreates(t *testing.T) {
	api := new(linearFake)
	o := linearOptions{action: "check", team: linearTeamID}
	got, err := runLinear(t.Context(), nil, api, o)
	if err != nil || !strings.Contains(got, linearTeamID) || !strings.Contains(got, "DEV") ||
		!strings.Contains(got, "起票権限は未確認") || strings.Contains(got, linearActorID) {
		t.Fatalf("check: %q %v", got, err)
	}
	o.finding = otherTeamID
	if _, err := runLinear(t.Context(), nil, api, o); err == nil || api.destinations != 1 || api.created != 0 {
		t.Fatal("check accepted a finding or contacted more than the selected team")
	}
}

func (a *linearFake) Create(_ context.Context, team, id, title, description string) (linear.Issue, error) {
	a.created++
	a.saved = linear.Issue{
		ID: id, Team: linear.Team{ID: team, Key: "DEV"}, Identifier: "DEV-1",
		URL: "https://linear.app/demo/issue/DEV-1/private-title",
	}
	a.saved.State.Name = "Todo"
	if a.lost {
		return linear.Issue{}, errors.New("lost response")
	}
	return a.saved, nil
}

func (a *linearFake) Lookup(_ context.Context, team, ref string) (string, linear.Issue, error) {
	if !a.saved.Matches(team, ref) {
		return "", linear.Issue{}, errors.New("issue not found")
	}
	return linearActorID, a.saved, nil
}

func seedLinearFinding(t *testing.T, db *store.Store) string {
	t.Helper()
	if !db.SaveObserved(&model.AlertRecord{
		Alert: model.Alert{
			Owner: "private-org", Repo: "private-repo", Number: 42, Summary: "private-body",
			CVEID: "CVE-2099-1234", PackageName: "private-package", Severity: model.SeverityHigh, CreatedAt: time.Now().UTC(),
		},
		State: model.AlertStateApproved, EvalStatus: model.EvalStatusDone,
	}) {
		t.Fatal("seed finding")
	}
	rows, err := db.QueryFindings(context.Background())
	if err != nil || len(rows) != 1 {
		t.Fatalf("seed: %v %#v", err, rows)
	}
	return rows[0].ID
}

func approvedLinear(t *testing.T, db *store.Store, a *linearFake, id string) linearOptions {
	t.Helper()
	o := linearOptions{action: "preview", finding: id, team: linearTeamID}
	result, err := runLinear(context.Background(), db, a, o)
	if err != nil || !strings.Contains(result, id) || strings.Contains(result, "private-") || a.created != 0 {
		t.Fatalf("preview: %s %v", result, err)
	}
	_, code, ok := strings.Cut(result, "--approve ")
	if !ok || len(code) != 64 {
		t.Fatalf("approval missing: %s", result)
	}
	o.action, o.approve = "create", code
	return o
}

func TestLinearApprovalIsScopedAndOnlyCreatesOnce(t *testing.T) {
	ctx := context.Background()
	db := store.New()
	t.Cleanup(func() { _ = db.Close() })
	id := seedLinearFinding(t, db)
	a := &linearFake{}
	o := approvedLinear(t, db, a, id)
	changed := o
	changed.team = otherTeamID
	if _, err := runLinear(ctx, db, a, changed); err == nil || a.created != 0 {
		t.Fatal("reused approval across teams")
	}
	changed = o
	changed.title = "a different title"
	if _, err := runLinear(ctx, db, a, changed); err == nil || a.created != 0 {
		t.Fatal("reused approval for edited content")
	}
	msg, err := runLinear(ctx, db, a, o)
	if err != nil || a.created != 1 || !strings.Contains(msg, "DEV-1") || strings.Contains(msg, "private") {
		t.Fatalf("create: %v %q", err, msg)
	}
	if _, err := runLinear(ctx, db, a, o); err == nil || a.created != 1 {
		t.Fatal("duplicate creation")
	}
	a.saved.Team.ID, a.saved.ID = otherTeamID, "00000000-0000-4000-8000-000000000004"
	o = linearOptions{action: "link", finding: id, team: otherTeamID, issue: "DEV-1"}
	if _, err := runLinear(ctx, db, a, o); err != nil || a.created != 1 {
		t.Fatalf("link: %v", err)
	}
	links, err := db.LinearLinks(ctx, id)
	if err != nil || len(links) != 2 || links[0].Issue.ID == links[1].Issue.ID {
		t.Fatalf("team links: %+v %v", links, err)
	}
}

func TestLinearLostResponseSurvivesRestartAndReconcilesWithoutResolving(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "store.db")
	db, err := store.NewWithPath(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	id := seedLinearFinding(t, db)
	a := &linearFake{lost: true}
	o := approvedLinear(t, db, a, id)
	if _, err := runLinear(ctx, db, a, o); err == nil || !strings.Contains(err.Error(), "sync") {
		t.Fatalf("lost response: %v", err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	db, err = store.NewWithPath(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runLinear(ctx, db, a, o); err == nil || a.created != 1 {
		t.Fatal("replayed an uncertain request")
	}
	a.saved.State.Name = "Done"
	o.action, o.approve = "sync", ""
	if _, err := runLinear(ctx, db, a, o); err != nil || a.created != 1 {
		t.Fatalf("sync: %v", err)
	}
	links, err := db.LinearLinks(ctx, id)
	if err != nil || len(links) != 1 || links[0].Issue.State.Name != "Done" || links[0].Issue.URL != a.saved.Link() {
		t.Fatalf("receipt: %v %+v", err, links)
	}
	d, err := db.GetFindingDetail(ctx, id)
	if err != nil || d.Finding.SourceStatus != model.SourceStatusActive || d.Finding.TriageStatus != model.TriageStatusNew {
		t.Fatal("Linear completion changed finding state")
	}
	if len(d.Events) < 3 || d.Events[len(d.Events)-1].EventType != "linear.confirmed" {
		t.Fatalf("missing audit: %+v", d.Events)
	}
}

func TestLinearRetryRequiresFreshApprovalAndKeepsReservedUUID(t *testing.T) {
	db := store.New()
	t.Cleanup(func() { _ = db.Close() })
	id := seedLinearFinding(t, db)
	ctx := context.Background()
	a := &linearFake{lost: true}
	o := approvedLinear(t, db, a, id)
	if _, err := runLinear(ctx, db, a, o); err == nil {
		t.Fatal("expected uncertain result")
	}
	reserved := a.saved.ID
	a.saved = linear.Issue{}
	o.retryID = reserved
	if _, err := runLinear(ctx, db, a, o); err == nil || a.created != 1 {
		t.Fatal("reused original approval")
	}
	o.action, o.approve = "preview", ""
	result, err := runLinear(ctx, db, a, o)
	if err != nil || !strings.Contains(result, reserved) {
		t.Fatalf("preview: %q %v", result, err)
	}
	_, code, ok := strings.Cut(result, "--approve ")
	if !ok {
		t.Fatal("no retry approval")
	}
	o.action, o.approve = "create", code
	a.lost = false
	if _, err := runLinear(ctx, db, a, o); err != nil || a.saved.ID != reserved || a.created != 2 {
		t.Fatalf("explicit retry: %v", err)
	}
	if _, err := runLinear(ctx, db, a, o); err == nil || a.created != 2 {
		t.Fatal("reused retry after confirmation")
	}
}
