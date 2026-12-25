package store

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/webauth"
)

func TestRemediationRequiresLiveAuthorityAndExactApproval(t *testing.T) {
	f := newRemediationFixture(t)
	ctx := t.Context()
	p := f.propose(t)
	other := f.other.Asset.ID
	for _, a := range []RemediationAccess{
		f.access(t, "viewer", webauth.Viewer, p.Preview.Target.AssetID, other),
		f.access(t, "one", webauth.Analyst, p.Preview.Target.AssetID),
		f.access(t, "wrong", webauth.Admin, other),
		{},
	} {
		if _, err := f.w.Plan(ctx, a, f.draft); !errors.Is(err, ErrRemediationDenied) {
			t.Fatalf("unauthorized plan %q: %v", a.Principal.Subject, err)
		}
		if history, err := f.w.History(ctx, a, p.Key.ID); !errors.Is(err, ErrRemediationDenied) || len(history) > 0 {
			t.Fatalf("unauthorized history %q: %v", a.Principal.Subject, err)
		}
	}
	changed := f.draft
	changed.Replacement = "sha256:" + strings.Repeat("d", 64)
	if _, err := f.w.Plan(ctx, f.author, changed); !errors.Is(err, ErrRemediationConflict) {
		t.Fatalf("rebound command: %v", err)
	}
	if _, err := f.w.Plan(ctx, f.reviewer, f.draft); !errors.Is(err, ErrRemediationConflict) {
		t.Fatalf("rebound proposer: %v", err)
	}
	stale := p.Key
	stale.Digest = "sha256:" + strings.Repeat("0", 64)
	expiry := f.now.Add(time.Hour)
	if _, err := f.w.Approve(ctx, f.reviewer, stale, expiry); !errors.Is(err, ErrRemediationConflict) {
		t.Fatalf("wrong target key: %v", err)
	}
	self := f.author
	self.Permit = func(string, string, RemediationKey) bool { return true }
	admin := f.reviewer
	admin.Permit = nil
	revoked := f.reviewer
	revoked.Principal.Revoked = true
	for _, a := range []RemediationAccess{self, admin, revoked} {
		if _, err := f.w.Approve(ctx, a, p.Key, expiry); !errors.Is(err, ErrRemediationDenied) {
			t.Fatalf("invalid approval by %q: %v", a.Principal.Subject, err)
		}
	}
	if _, err := f.w.Execute(ctx, f.author, p.Key); err == nil {
		t.Fatal("ran before approval")
	}
	if _, err := f.w.Approve(ctx, f.reviewer, p.Key, expiry); err != nil {
		t.Fatal(err)
	}
	if _, err := f.w.Execute(ctx, admin, p.Key); !errors.Is(err, ErrRemediationDenied) {
		t.Fatalf("admin executed: %v", err)
	}
	lost := f.author
	lost.Permit = func(actor, step string, key RemediationKey) bool { return step != "approve" }
	if _, err := f.w.Execute(ctx, lost, p.Key); !errors.Is(err, ErrRemediationDenied) {
		t.Fatalf("removed grant: %v", err)
	}
	calls := 0
	lost = f.author
	lost.Recheck = func(s webauth.SessionSnapshot) (*webauth.Policy, time.Time, error) {
		calls++
		if calls == 2 {
			return nil, f.now, nil
		}
		return f.author.Recheck(s)
	}
	if _, err := f.w.Execute(ctx, lost, p.Key); !errors.Is(err, ErrRemediationDenied) || calls != 2 {
		t.Fatalf("authority at commit: %v", err)
	}
	f.now = expiry
	if _, err := f.w.Execute(ctx, f.author, p.Key); !errors.Is(err, ErrRemediationDenied) {
		t.Fatalf("expired approval: %v", err)
	}
	cancelled, err := f.w.Cancel(ctx, f.author, p.Key)
	if err != nil || cancelled.State != "cancelled" || cancelled.Revision != 3 || f.provider.calls.Load() != 0 {
		t.Fatalf("cancel: %+v %v", cancelled, err)
	}
	if _, err := f.w.Execute(ctx, f.author, p.Key); err == nil {
		t.Fatal("executed a cancelled action")
	}
}

func TestRemediationRejectsChangedPreviewOrStaleSource(t *testing.T) {
	for _, tc := range []struct{ name, stmt string }{
		{"assignee", ""},
		{"commit", `UPDATE ingest_runs SET body_json=json_set(body_json,'$.trivy_ci.commit','2222222222222222222222222222222222222222')`},
		{"missing provenance", `UPDATE ingest_runs SET body_json=json_remove(body_json,'$.trivy_ci')`},
		{"version", `UPDATE findings SET body_json=json_set(body_json,'$.fixed_version','2.0.0')`},
		{"file", `UPDATE findings SET body_json=json_set(body_json,'$.file_path','other.lock')`},
		{"closed", `UPDATE findings SET source_status='resolved'`},
		{"triage", `UPDATE findings SET triage_status='triaged',body_json=json_set(body_json,'$.triage_status','triaged')`},
		{"triage decision", `INSERT INTO events SELECT id,id,'finding.triage_status_changed','fixture',last_seen,'','','{}' FROM findings`},
		{"link", `UPDATE linear_links SET revision=revision+1,state_name='Done'`},
		{"coverage", `UPDATE ingest_runs SET coverage='partial'`},
		{"observation", `UPDATE observations SET fingerprint='other'`},
		{"asset", `UPDATE assets SET environment='other',body_json=json_set(body_json,'$.environment','other')`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newRemediationFixture(t)
			ctx := t.Context()
			r := f.approve(t)
			if tc.stmt == "" {
				if _, err := f.s.RecordInvestigation(ctx, InvestigationChange{Action: "update", ID: f.draft.CaseID, Revision: 1,
					Owner: "new owner", Actor: "synthetic", Reason: "handoff"}, f.now); err != nil {
					t.Fatal(err)
				}
			} else if _, err := f.s.db.ExecContext(ctx, tc.stmt); err != nil {
				t.Fatal(err)
			}
			if _, err := f.w.Execute(ctx, f.author, r.Key); !errors.Is(err, ErrRemediationConflict) || f.provider.calls.Load() != 0 {
				t.Fatalf("stale target accepted: %v", err)
			}
		})
	}
}

func TestRemediationReservationSurvivesDisconnectAndRestart(t *testing.T) {
	f := newRemediationFixture(t)
	ctx := t.Context()
	r := f.approve(t)
	f.provider.disconnected = true
	errs := make(chan error, 8)
	for range cap(errs) {
		go func() {
			got, err := f.w.Execute(ctx, f.author, r.Key)
			if err == nil && (got.State != "unknown" || got.Receipt.ID != "") {
				err = errors.New("uncertain result accepted")
			}
			errs <- err
		}()
	}
	var winners int
	for range cap(errs) {
		if err := <-errs; err == nil {
			winners++
		} else if !errors.Is(err, ErrRemediationConflict) {
			t.Fatal(err)
		}
	}
	if winners != 1 || f.provider.calls.Load() != 1 {
		t.Fatalf("%d accepted, %d calls", winners, f.provider.calls.Load())
	}
	if err := f.s.Close(); err != nil {
		t.Fatal(err)
	}
	f.open(t)
	if _, err := f.w.Cancel(ctx, f.author, r.Key); err == nil {
		t.Fatal("cancelled an uncertain attempt")
	}
	if _, err := f.w.Execute(ctx, f.author, r.Key); err == nil {
		t.Fatal("executed again after restart")
	}
	original := f.author
	f.draft.ID = "00000000-0000-4000-a000-000000000024"
	duplicate := f.approve(t)
	if _, err := f.w.Execute(ctx, f.author, duplicate.Key); !errors.Is(err, ErrRemediationConflict) {
		t.Fatalf("second key bypassed unknown outcome: %v", err)
	}
	f.now = f.now.Add(2 * time.Hour)
	receipt := f.provider.receipt
	f.provider.receipt.Key = duplicate.Key
	unknown, err := f.w.Reconcile(ctx, original, r.Key)
	if err != nil || unknown.State != "unknown" || unknown.Receipt.ID != "" || unknown.PullRequestURL() != "" {
		t.Fatalf("accepted unrelated receipt: %+v %v", unknown, err)
	}
	f.provider.receipt = receipt
	got, err := f.w.Reconcile(ctx, original, r.Key)
	if err != nil || got.State != "succeeded" || got.Verification != "pending" || got.Receipt != receipt ||
		f.provider.calls.Load() != 1 || f.provider.lookups.Load() != 2 {
		t.Fatalf("lookup: %+v err=%v", got, err)
	}
	if _, err := f.w.Reconcile(ctx, original, r.Key); err == nil || f.provider.lookups.Load() != 2 {
		t.Fatal("looked up a settled outcome")
	}
	history, err := f.w.History(ctx, original, r.Key.ID)
	if err != nil || len(history) != 6 || strings.Contains(securityQueryTestJSON(t, history), "do-not-store-provider-text") {
		t.Fatalf("restart history: %+v err=%v", history, err)
	}
}

func TestRemediationAtomicAuditAndIndependentTargets(t *testing.T) {
	f := newRemediationFixture(t)
	ctx := t.Context()
	r := f.approve(t)
	exec := func(stmt string) {
		t.Helper()
		if _, err := f.s.db.ExecContext(ctx, stmt); err != nil {
			t.Fatal(err)
		}
	}
	exec(`CREATE TRIGGER stop_audit BEFORE INSERT ON events WHEN NEW.event_type='remediation.execute'
        BEGIN SELECT RAISE(IGNORE); END`)
	if _, err := f.w.Execute(ctx, f.author, r.Key); err == nil || f.provider.calls.Load() != 0 {
		t.Fatal("called without reservation audit")
	}
	exec(`DROP TRIGGER stop_audit`)
	exec(`CREATE TRIGGER stop_receipt BEFORE INSERT ON remediation_revisions WHEN NEW.revision=4
        BEGIN SELECT RAISE(ABORT,'synthetic failure'); END`)
	if _, err := f.w.Execute(ctx, f.author, r.Key); err == nil || f.provider.calls.Load() != 1 {
		t.Fatal("missing receipt error")
	}
	if _, err := f.w.Execute(ctx, f.author, r.Key); err == nil || f.provider.calls.Load() != 1 {
		t.Fatal("resent after failed receipt write")
	}
	exec(`DROP TRIGGER stop_receipt`)
	history, err := f.w.History(ctx, f.author, r.Key.ID)
	if err != nil || len(history) != 3 || history[2].State != "executing" {
		t.Fatalf("reservation: %+v err=%v", history, err)
	}
	if events, err := f.s.QueryEvents(ctx, "remediation:"+r.Key.ID); err != nil || len(events) != 3 {
		t.Fatalf("orphan event: %+v err=%v", events, err)
	}
	f.provider.receipt.Result, f.provider.receipt.Merged, f.provider.receipt.PRNumber = "failed", false, 0
	failed, err := f.w.Reconcile(ctx, f.author, r.Key)
	if err != nil || failed.State != "failed" || failed.Verification != "" {
		t.Fatalf("failed receipt: %+v err=%v", failed, err)
	}
	if _, err := f.w.Inspect(ctx, f.author, r.Key); err == nil || f.provider.scans.Load() != 0 {
		t.Fatal("failed action verified")
	}

	original := f.author
	f.draft.ID = "00000000-0000-4000-a000-000000000025"
	f.draft.FindingID, f.draft.TeamID = f.other.Finding.ID, ""
	other := f.approve(t)
	if _, err := f.w.Execute(ctx, original, other.Key); !errors.Is(err, ErrRemediationDenied) {
		t.Fatalf("borrowed grant: %v", err)
	}
	got, err := f.w.Execute(ctx, f.author, other.Key)
	if err != nil || got.State != "succeeded" || got.Preview.Target.AssetID == r.Preview.Target.AssetID || got.Preview.Issue.ID != "" {
		t.Fatalf("mixed targets: %+v err=%v", got, err)
	}
	first, err := f.w.History(ctx, f.author, r.Key.ID)
	if err != nil || first[len(first)-1] != failed {
		t.Fatalf("overwrote first outcome: %+v err=%v", first, err)
	}
	if _, err := f.s.db.ExecContext(ctx, "DELETE FROM remediation_revisions"); err == nil {
		t.Fatal("deleted history")
	}
	if _, err := f.s.db.ExecContext(ctx, "UPDATE remediation_revisions SET body_json='{}'"); err == nil {
		t.Fatal("rewrote history")
	}
}

func TestRemediationRejectsUnrelatedOrReusedScan(t *testing.T) {
	f := newRemediationFixture(t)
	ctx := t.Context()
	r := f.approve(t)
	got, err := f.w.Execute(ctx, f.author, r.Key)
	if err != nil {
		t.Fatal(err)
	}
	check := f.evidence(got, 1)
	for _, mutate := range []func(*RemediationCheck){
		func(c *RemediationCheck) { c.Key.Digest = "" },
		func(c *RemediationCheck) { c.Scope = "other" },
		func(c *RemediationCheck) { c.CITarget = "other" },
		func(c *RemediationCheck) { c.Source = "other" },
		func(c *RemediationCheck) { c.SourceFindingID = f.other.Observation.SourceFindingID },
		func(c *RemediationCheck) { c.AssetID = f.other.Asset.ID },
		func(c *RemediationCheck) { c.Environment = "other" },
		func(c *RemediationCheck) { c.Resource = r.Preview.Target.Resource },
		func(c *RemediationCheck) { c.Version = r.Preview.Target.Installed },
		func(c *RemediationCheck) { c.StartedAt = got.SucceededAt },
		func(c *RemediationCheck) { c.FinishedAt = f.now.Add(time.Second) },
		func(c *RemediationCheck) { c.RunID = r.Preview.RunID },
	} {
		f.provider.check = check
		mutate(&f.provider.check)
		if _, err := f.w.Inspect(ctx, f.author, r.Key); !errors.Is(err, ErrRemediationConflict) {
			t.Fatalf("wrong evidence accepted: %+v err=%v", f.provider.check, err)
		}
	}
	f.provider.check = check
	if current, err := f.w.Inspect(ctx, f.author, r.Key); err != nil || current.Verification != "verified" || current.Revision != 5 {
		t.Fatalf("valid rescan: %+v err=%v", current, err)
	}
	f.provider.check = f.evidence(got, 1)
	if _, err := f.w.Inspect(ctx, f.author, r.Key); err == nil {
		t.Fatal("reused scan ID")
	}
	if events, err := f.s.QueryEvents(ctx, "remediation:"+r.Key.ID); err != nil || len(events) != 5 {
		t.Fatalf("duplicate scan wrote audit: %+v err=%v", events, err)
	}
}
