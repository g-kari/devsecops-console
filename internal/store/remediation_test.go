package store

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/linear"
	"github.com/g-kari/dependabot-alert-notice/internal/model"
	"github.com/g-kari/dependabot-alert-notice/internal/trivyartifact"
	"github.com/g-kari/dependabot-alert-notice/internal/webauth"
)

type simulatedRemediation struct {
	calls, lookups, scans atomic.Int32
	disconnected          bool
	receipt               RemediationReceipt
	check                 RemediationCheck
}

func (p *simulatedRemediation) Execute(_ context.Context, key RemediationKey, target RemediationTarget) (RemediationReceipt, error) {
	p.calls.Add(1)
	p.receipt = RemediationReceipt{Key: key, ID: "00000000-0000-4000-a000-000000000030", Result: "succeeded",
		Repository: target.Repository, Commit: target.Commit, Replacement: target.Replacement, PRNumber: 12, Merged: true}
	if p.disconnected {
		return p.receipt, errors.New("synthetic disconnect: do-not-store-provider-text")
	}
	return p.receipt, nil
}

func (p *simulatedRemediation) Lookup(_ context.Context, _ RemediationKey) (RemediationReceipt, error) {
	p.lookups.Add(1)
	return p.receipt, nil
}

func (p *simulatedRemediation) Inspect(_ context.Context, _ RemediationKey) (RemediationCheck, error) {
	p.scans.Add(1)
	return p.check, nil
}

type remediationFixture struct {
	db               string
	s                *Store
	w                *RemediationWorkflow
	now              time.Time
	draft            RemediationDraft
	other            model.SecurityFinding
	provider         simulatedRemediation
	author, reviewer RemediationAccess
}

func (f *remediationFixture) open(t *testing.T) {
	t.Helper()
	var err error
	f.s, err = NewWithPath(f.db)
	if err != nil {
		t.Fatal(err)
	}
	f.w, err = NewRemediationWorkflow(t.Context(), f.s, &f.provider)
	if err != nil {
		t.Fatal(err)
	}
}

func (f *remediationFixture) access(t *testing.T, subject string, role webauth.Role, assets ...string) RemediationAccess {
	t.Helper()
	var grants []webauth.Grant
	for _, id := range assets {
		grants = append(grants, webauth.Grant{Subject: subject, Scope: "asset:" + id, Role: role})
	}
	const issuer = "synthetic"
	policy, err := webauth.NewPolicy(issuer, grants)
	if err != nil {
		t.Fatal(err)
	}
	return RemediationAccess{
		Principal: webauth.SessionSnapshot{Provider: webauth.Provider, Issuer: issuer, Subject: subject,
			AuthenticatedAt: f.now.Add(-time.Hour), ExpiresAt: f.now.Add(14 * 24 * time.Hour)},
		Recheck: func(webauth.SessionSnapshot) (*webauth.Policy, time.Time, error) {
			return policy, f.now, nil
		},
	}
}

func newRemediationFixture(t *testing.T) *remediationFixture {
	t.Helper()
	return remediationFixtureForEnvironment(t, "staging")
}

func remediationFixtureForEnvironment(t *testing.T, environment string) *remediationFixture {
	t.Helper()
	ctx := t.Context()
	f := &remediationFixture{db: filepath.Join(t.TempDir(), "offline.db")}
	f.open(t)
	t.Cleanup(func() {
		if err := f.s.Close(); err != nil {
			t.Errorf("close remediation store: %v", err)
		}
	})
	// Synthetic complete evidence, without changing the real importer's
	// partial-coverage contract.
	run, item := importFixture()
	f.now = run.StartedAt.Add(time.Minute)
	run.Coverage = "full"
	run.TrivyCI = model.TrivyCIProvenance{Repository: "example/project", Commit: strings.Repeat("1", 40),
		WorkflowID: 1, RunID: 2, RunAttempt: 1, ArtifactID: 3, Target: environment + "-image", ScannerVersion: "v0.68.1"}
	run.ID = trivyartifact.IngestRunID(run.Scope, run.TrivyCI)
	item.Observation.IngestRunID = run.ID
	item.Asset.Type, item.Asset.NativeID, item.Asset.Environment = "container_image", "sha256:"+strings.Repeat("a", 64), environment
	item.Finding.PackageEcosystem, item.Finding.FilePath, item.Finding.FixedVersion = "npm", "app/package-lock.json", "1.1.0"
	item.Observation.RawRef = "do-not-store-raw-ref"
	f.other = item
	f.other.Asset.ID = "00000000-0000-8000-8000-000000000012"
	f.other.Asset.NativeID = "sha256:" + strings.Repeat("b", 64)
	f.other.Finding.ID, f.other.Finding.AssetID = "00000000-0000-8000-8000-000000000013", f.other.Asset.ID
	f.other.Observation.ID = "00000000-0000-8000-8000-000000000014"
	f.other.Observation.FindingID, f.other.Observation.SourceFindingID = f.other.Finding.ID, "other-native"
	tx, err := f.s.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := insertIngestRun(ctx, tx, run); err != nil {
		t.Fatal(err)
	}
	for _, v := range []model.SecurityFinding{item, f.other} {
		if err := projectSecurityFinding(ctx, tx, v); err != nil {
			t.Fatal(err)
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	c, err := f.s.RecordInvestigation(ctx, InvestigationChange{Action: "create", Actor: "synthetic", Name: "update",
		Findings: []string{item.Finding.ID, f.other.Finding.ID}, Owner: "package-team", Reason: "private-case-notes", Due: f.now.Add(time.Hour)}, f.now)
	if err != nil {
		t.Fatal(err)
	}
	issue := linear.Issue{ID: "00000000-0000-4000-a000-000000000020", Team: linear.Team{ID: "00000000-0000-4000-a000-000000000021", Key: "DEMO"},
		Identifier: "DEMO-7", URL: "https://linear.app/example/issue/DEMO-7"}
	issue.State.Name = "Todo"
	if err := f.s.LinkLinear(ctx, item.Finding, issue, "00000000-0000-4000-a000-000000000022"); err != nil {
		t.Fatal(err)
	}
	f.draft = RemediationDraft{ID: "00000000-0000-4000-a000-000000000023", CaseID: c.ID, FindingID: item.Finding.ID,
		TeamID:      issue.Team.ID,
		Replacement: "sha256:" + strings.Repeat("c", 64), Impact: "rebuild the staging image"}
	f.author = f.access(t, "analyst", webauth.Analyst, item.Asset.ID, f.other.Asset.ID)
	f.reviewer = f.access(t, "reviewer", webauth.Admin, item.Asset.ID, f.other.Asset.ID)
	return f
}

func (f *remediationFixture) propose(t *testing.T) RemediationRecord {
	t.Helper()
	r, err := f.w.Plan(t.Context(), f.author, f.draft)
	if err != nil || r.State != "pending_approval" {
		t.Fatalf("plan=%+v, err=%v", r, err)
	}
	permit := func(actor, step string, key RemediationKey) bool {
		if r.Key != key {
			return false
		}
		switch step {
		case "approve":
			return actor == f.reviewer.actor()
		case "execute", "inspect", "reconcile":
			return actor == f.author.actor()
		}
		return false
	}
	f.reviewer.Permit, f.author.Permit = permit, permit
	return r
}

func (f *remediationFixture) approve(t *testing.T) RemediationRecord {
	t.Helper()
	p := f.propose(t)
	r, err := f.w.Approve(t.Context(), f.reviewer, p.Key, f.now.Add(time.Hour))
	if err != nil || r.State != "approved" {
		t.Fatalf("approve=%+v, err=%v", r, err)
	}
	return r
}

func (f *remediationFixture) evidence(r RemediationRecord, seq int) RemediationCheck {
	target := r.Preview.Target
	f.now = f.now.Add(time.Minute)
	return RemediationCheck{Key: r.Key, RunID: fmt.Sprintf("00000000-0000-4000-a000-%012d", seq+100), Source: target.Source,
		Scope: target.Scope, SourceFindingID: target.SourceFindingID, CITarget: target.CITarget, AssetID: target.AssetID, Environment: target.Environment,
		Resource: target.Replacement, Version: target.Fixed, StartedAt: f.now.Add(-time.Second), FinishedAt: f.now,
		Result: "success", Coverage: "full", Observation: "absent"}
}

func TestRemediationTracksOneTargetThroughReinspectionAndRecurrence(t *testing.T) {
	ctx := t.Context()
	f := newRemediationFixture(t)
	if !f.s.SaveObserved(phase0Record()) {
		t.Fatal("seed unrelated approved alert")
	}
	legacy := securityQueryTestJSON(t, f.s.List())
	if none, err := f.w.ForFinding(ctx, f.author, f.draft.CaseID, f.draft.FindingID); err != nil || len(none) != 0 {
		t.Fatalf("new candidate has action records: %+v, err=%v", none, err)
	}
	before, err := f.s.QueryFindings(ctx)
	if err != nil {
		t.Fatal(err)
	}
	observations, err := f.s.QueryObservations(ctx, f.draft.FindingID)
	if err != nil {
		t.Fatal(err)
	}
	r := f.approve(t)
	p := r.Preview
	if p.Owner != "package-team" || p.CaseRevision != 1 || p.Issue.Identifier != "DEMO-7" || p.Issue.URL != "https://linear.app/example/issue/DEMO-7" ||
		p.Target.Diff != "--- app/package-lock.json\n+++ app/package-lock.json\n-example@1.0.0\n+example@1.1.0" || p.Target.FindingID != f.draft.FindingID ||
		p.Target.AssetID != "00000000-0000-8000-8000-000000000002" || p.ObservationID != observations[0].ID || p.RunID != observations[0].IngestRunID ||
		r.Approver != f.reviewer.actor() || f.provider.calls.Load() != 0 {
		t.Fatalf("incorrect approval %+v", r)
	}
	r, err = f.w.Execute(ctx, f.author, r.Key)
	if err != nil || r.State != "succeeded" || r.Verification != "pending" || !r.Receipt.Merged || r.PullRequestURL() != "https://github.com/example/project/pull/12" {
		t.Fatalf("execute=%+v, err=%v", r, err)
	}
	links, err := f.s.LinearLinks(ctx, f.draft.FindingID)
	if err != nil || len(links) != 1 {
		t.Fatalf("links=%+v err=%v", links, err)
	}
	done := links[0].Issue
	done.State.Name = "Done"
	if err := f.s.RefreshLinear(ctx, f.draft.FindingID, links[0], done, "00000000-0000-4000-a000-000000000022"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.s.RecordInvestigation(ctx, InvestigationChange{Action: "update", ID: f.draft.CaseID, Revision: 1, Status: "closed",
		Actor: "fixture", Reason: "completed issue"}, f.now); err != nil {
		t.Fatal(err)
	}
	replay, err := f.w.Plan(ctx, f.author, f.draft)
	if err != nil || replay != r || replay.Verification != "pending" {
		t.Fatalf("completion changed verification: %+v %v", replay, err)
	}
	for i, tc := range []struct{ result, coverage, observation, want string }{
		{"failed", "full", "absent", "inconclusive"},
		{"partial", "partial", "absent", "inconclusive"},
		{"success", "partial", "absent", "inconclusive"},
		{"success", "full", "unknown", "inconclusive"},
		{"success", "full", "active", "detected"},
		{"success", "full", "absent", "verified"},
		{"success", "full", "active", "recurred"},
		{"success", "partial", "resolved", "verified"},
	} {
		check := f.evidence(r, i)
		check.Result, check.Coverage, check.Observation = tc.result, tc.coverage, tc.observation
		f.provider.check = check
		current, err := f.w.Inspect(ctx, f.author, r.Key)
		if err != nil || current.Verification != tc.want || current.Check != check || current.State != "succeeded" {
			t.Fatalf("check %+v got %+v, err=%v", tc, current, err)
		}
	}
	history, err := f.w.History(ctx, f.reviewer, r.Key.ID)
	if err != nil || len(history) != 12 {
		t.Fatalf("history length=%d err=%v", len(history), err)
	}
	current, err := f.w.ForFinding(ctx, f.author, f.draft.CaseID, f.draft.FindingID)
	if err != nil || len(current) != 1 || current[0] != history[len(history)-1] {
		t.Fatalf("closed case lookup: %+v err=%v", current, err)
	}
	events, err := f.s.QueryEvents(ctx, "remediation:"+r.Key.ID)
	if err != nil || len(events) != len(history) {
		t.Fatalf("events=%+v err=%v", events, err)
	}
	for i, h := range history {
		e := events[i]
		if h.Revision != i+1 || h.Preview != p || h.Key != r.Key || e.ID != h.EventID || e.BeforeRef != r.Key.Digest ||
			e.AfterRef != journalDigest([]byte(securityQueryTestJSON(t, h))) || e.Actor != "web:"+h.Actor ||
			(i > 0 && h.Approver != f.reviewer.actor()) || (i == 1 && h.Actor != h.Approver) {
			t.Fatalf("audit mismatch at %d: %+v %+v", i, h, e)
		}
	}
	for _, private := range []string{"do-not-store-raw-ref", "private-case-notes", "reviewer", "analyst"} {
		if strings.Contains(securityQueryTestJSON(t, history), private) {
			t.Errorf("unexpected private field %q", private)
		}
	}
	if got, err := f.s.QueryFindings(ctx); err != nil || !reflect.DeepEqual(got, before) {
		t.Fatalf("source or triage changed: %+v err=%v", got, err)
	}
	if got := securityQueryTestJSON(t, f.s.List()); got != legacy {
		t.Fatal("legacy approval or evaluation changed")
	}
	if got, err := f.s.QueryObservations(ctx, r.Preview.Target.FindingID); err != nil || !reflect.DeepEqual(got, observations) {
		t.Fatalf("observations changed: %+v err=%v", got, err)
	}
}
