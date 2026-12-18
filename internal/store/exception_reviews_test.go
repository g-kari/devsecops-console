package store

import (
	_ "embed"
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/findingtriage"
	"github.com/g-kari/dependabot-alert-notice/internal/model"
	"github.com/g-kari/dependabot-alert-notice/internal/webauth"
)

// Only these temporary stores install the review ledger and observation trigger.
//
//go:embed migrations/exception_reviews.sql
var exceptionReviewSchema string

type reviewFixture struct {
	t      *testing.T
	db     *Store
	path   string
	at     time.Time
	target model.SecurityFinding
	c      Investigation
	policy *webauth.Policy
	seq    int
}

func newReviewFixture(t *testing.T) *reviewFixture {
	t.Helper()
	x := &reviewFixture{t: t, path: filepath.Join(t.TempDir(), "reviews.db"), at: time.Date(2026, 12, 5, 1, 0, 0, 0, time.UTC)}
	x.open()
	if _, err := x.db.db.Exec(exceptionReviewSchema); err != nil {
		t.Fatal(err)
	}
	x.observe("open", model.SeverityHigh)
	x.createCase(x.target.Finding.ID)
	return x
}

func (x *reviewFixture) createCase(ids ...string) {
	x.t.Helper()
	x.c = Investigation{}
	x.at = x.at.Add(time.Minute)
	x.caseChange(InvestigationChange{Action: "create", Findings: ids, Name: "synthetic", Owner: "team", Due: x.at.Add(time.Hour)})
	x.caseChange(InvestigationChange{Action: "exception", Approver: "recorded-authority", Evidence: "DEC-2", Control: "isolate", Review: "check release", Until: x.at.Add(2 * time.Hour)})
	scope := "asset:" + x.target.Asset.ID
	p, err := webauth.NewPolicy("test", []webauth.Grant{
		{Subject: "analyst", Scope: scope, Role: webauth.Analyst},
		{Subject: "admin", Scope: scope, Role: webauth.Admin},
		{Subject: "viewer", Scope: scope, Role: webauth.Viewer},
		{Subject: "foreign", Scope: "asset:other", Role: webauth.Admin},
	})
	if err != nil {
		x.t.Fatal(err)
	}
	x.policy = p
}

func (x *reviewFixture) open() {
	db, err := NewWithPath(x.path)
	if err != nil {
		x.t.Fatal(err)
	}
	x.db = db
	x.t.Cleanup(func() { _ = db.Close() })
}

func (x *reviewFixture) observe(state string, level model.Severity) {
	x.t.Helper()
	x.seq++
	run, items := codeScanningImportFixture(x.t, state, x.at, x.seq)
	items[0].Finding.Severity = level
	items[0].Observation.Fingerprint = fmt.Sprintf("%064x", x.seq)
	if _, err := x.db.ImportSecurityFindings(x.t.Context(), run, items); err != nil {
		x.t.Fatal(err)
	}
	x.target = items[0]
}

func (x *reviewFixture) caseChange(cmd InvestigationChange) {
	x.t.Helper()
	cmd.ID, cmd.Revision, cmd.Target = x.c.ID, x.c.Revision, x.target.Finding.ID
	cmd.Actor, cmd.Reason = "offline", "case reason"
	c, err := x.db.RecordInvestigation(x.t.Context(), cmd, x.at)
	if err != nil {
		x.t.Fatal(err)
	}
	x.c = c
}

func (x *reviewFixture) access(subject string) FindingTriageAccess {
	x.seq++
	return FindingTriageAccess{
		DecisionID:            fmt.Sprintf("%064x", x.seq),
		Principal:             webauth.SessionSnapshot{Provider: webauth.Provider, Issuer: "test", Subject: subject, AuthenticatedAt: x.at.Add(-time.Minute), ExpiresAt: x.at.Add(24 * time.Hour)},
		Recheck:               func(string) (*webauth.Policy, time.Time, error) { return x.policy, x.at, nil },
		UseReviewedExceptions: true,
	}
}

func (x *reviewFixture) command(action string, revision int) ExceptionReviewCommand {
	return ExceptionReviewCommand{Action: action, Reason: "private " + action, CaseID: x.c.ID, CaseRevision: x.c.Revision,
		FindingID: x.target.Finding.ID, ObservationID: x.target.Observation.ID, ExpectedRevision: revision}
}

func (x *reviewFixture) change(action string, revision int, subject string) ExceptionReview {
	x.t.Helper()
	r, err := x.db.ReviewFindingException(x.t.Context(), x.command(action, revision), x.access(subject))
	if err != nil {
		x.t.Fatalf("%s r%d: %v", action, revision, err)
	}
	return r
}

func (x *reviewFixture) read() ExceptionReviewPage {
	x.t.Helper()
	p, err := x.db.FindingExceptionHistory(x.t.Context(), x.c.ID, x.target.Finding.ID, 0, x.access("analyst"))
	if err != nil {
		x.t.Fatal(err)
	}
	return p
}

func (x *reviewFixture) triage(id string, rev uint64) error {
	x.t.Helper()
	to := model.TriageStatusTriaged
	if id != "" {
		to = model.TriageStatusRiskAccepted
	}
	_, err := x.db.WriteFindingTriage(x.t.Context(), findingtriage.Command{
		ID: fmt.Sprintf("test-%s-%d", x.target.Finding.ID, rev), FindingID: x.target.Finding.ID, Owner: "owner", Reason: "explicit", To: to, ExceptionID: id, ExpectedRevision: rev,
	}, x.access("analyst"))
	return err
}

func TestExceptionReviewExpiryAndSeparateTriage(t *testing.T) {
	x := newReviewFixture(t)
	ctx := t.Context()
	id := x.target.Finding.ID
	if err := x.triage("", 0); err != nil {
		t.Fatal(err)
	}
	if err := x.triage("DEC-2", 1); !errors.Is(err, findingtriage.ErrException) {
		t.Fatalf("case note accepted: %v", err)
	}
	req := x.change("request", 0, "analyst")
	if err := x.triage(req.DecisionID, 1); !errors.Is(err, findingtriage.ErrException) {
		t.Fatalf("request approved itself: %v", err)
	}
	approved := x.change("approve", 1, "admin")
	if p := x.read(); p.State != "approved" || len(p.Entries) != 2 || p.Entries[1].Actor == p.Entries[0].Actor || p.Entries[1].Reason != "private request" {
		t.Fatalf("review history=%+v", p)
	}
	before, err := x.db.GetFindingDetail(ctx, id)
	if err != nil || before.Finding.TriageStatus != model.TriageStatusTriaged || before.Finding.SourceStatus != model.SourceStatusActive {
		t.Fatalf("implicit change=%+v %v", before, err)
	}
	for _, e := range before.Events {
		if strings.Contains(fmt.Sprint(e), "private") || e.Actor == "admin" || e.Actor == "analyst" {
			t.Fatalf("private reason or actor leaked: %+v", e)
		}
	}
	x.at = x.c.Exceptions[id].Until.Add(-time.Nanosecond)
	if err := x.triage(approved.DecisionID, 1); err != nil {
		t.Fatal(err)
	}
	if err := x.triage("", 2); err != nil {
		t.Fatal(err)
	}
	beforeExpiry := previewDatabaseState(t, x.db)
	x.at = x.at.Add(time.Nanosecond)
	if p := x.read(); p.State != "expired" {
		t.Fatalf("at expiry=%+v", p)
	}
	if err := x.triage(approved.DecisionID, 3); !errors.Is(err, findingtriage.ErrException) {
		t.Fatalf("expired approval accepted: %v", err)
	}
	if _, err := x.db.GetFindingPreviewSnapshot(ctx, id, x.at); err != nil {
		t.Fatal(err)
	}
	if after := previewDatabaseState(t, x.db); !reflect.DeepEqual(beforeExpiry, after) || len(after["risk_deadlines"]) != 0 {
		t.Fatal("expiry, denied triage or preview wrote state")
	}
}

func TestExceptionReviewRequiresFreshDecisionAfterChange(t *testing.T) {
	for _, cause := range []string{"reopened", "severity_changed", "case_changed"} {
		t.Run(cause, func(t *testing.T) {
			x := newReviewFixture(t)
			if err := x.triage("", 0); err != nil {
				t.Fatal(err)
			}
			x.change("request", 0, "analyst")
			approved := x.change("approve", 1, "admin")
			x.at = x.at.Add(time.Minute)
			x.observe("open", model.SeverityHigh)
			if got := x.read().State; got != "approved" {
				t.Fatalf("unchanged observation: %s", got)
			}
			x.at = x.at.Add(time.Minute)
			switch cause {
			case "reopened":
				x.observe("fixed", model.SeverityHigh)
				if p := x.read(); p.State != "review_required" {
					t.Fatalf("source closed: %+v", p)
				}
				x.at = x.at.Add(time.Minute)
				x.observe("open", model.SeverityHigh)
			case "severity_changed":
				x.observe("open", model.SeverityCritical)
				if p := x.read(); p.Cause != cause {
					t.Fatalf("severity: %+v", p)
				}
				x.at = x.at.Add(time.Minute)
				x.observe("open", model.SeverityHigh)
			case "case_changed":
				x.caseChange(InvestigationChange{Action: "update", Status: "closed"})
			}
			if err := x.db.Close(); err != nil {
				t.Fatal(err)
			}
			x.open()
			if p := x.read(); p.State != "review_required" || p.Cause != cause || p.Revision != 2 {
				t.Fatalf("after restart: %+v", p)
			}
			if err := x.triage(approved.DecisionID, 1); !errors.Is(err, findingtriage.ErrException) {
				t.Fatalf("old approval accepted: %v", err)
			}
			if cause == "case_changed" {
				if _, err := x.db.ReviewFindingException(t.Context(), x.command("request", 2), x.access("analyst")); err == nil {
					t.Fatal("closed case accepted a new request")
				}
				x.change("revoke", 2, "admin")
				return
			}
			req := x.change("request", 2, "analyst")
			if req.Trigger != cause || req.Period.Until != approved.Period.Until {
				t.Fatalf("re-review lost transition or extended validity: %+v", req)
			}
			fresh := x.change("approve", 3, "admin")
			if err := x.triage(approved.DecisionID, 1); !errors.Is(err, findingtriage.ErrException) {
				t.Fatalf("old approval revived: %v", err)
			}
			if err := x.triage(fresh.DecisionID, 1); err != nil {
				t.Fatal(err)
			}
			p, err := x.db.FindingExceptionHistory(t.Context(), x.c.ID, x.target.Finding.ID, 3, x.access("analyst"))
			if err != nil || p.Revision != 4 || len(p.Entries) != 2 || p.Entries[0] != approved {
				t.Fatalf("older page=%+v %v", p, err)
			}
		})
	}
}

func TestExceptionReviewAuthorityAndAtomicRevoke(t *testing.T) {
	x := newReviewFixture(t)
	ctx := t.Context()
	for _, subject := range []string{"viewer", "foreign"} {
		if _, err := x.db.ReviewFindingException(ctx, x.command("request", 0), x.access(subject)); !errors.Is(err, findingtriage.ErrUnauthorized) {
			t.Fatalf("%s request: %v", subject, err)
		}
		if _, err := x.db.FindingExceptionHistory(ctx, x.c.ID, x.target.Finding.ID, 0, x.access(subject)); !errors.Is(err, findingtriage.ErrUnauthorized) {
			t.Fatalf("%s history: %v", subject, err)
		}
	}
	x.change("request", 0, "admin")
	for _, subject := range []string{"admin", "analyst"} {
		if _, err := x.db.ReviewFindingException(ctx, x.command("approve", 1), x.access(subject)); !errors.Is(err, findingtriage.ErrUnauthorized) {
			t.Fatalf("self or unauthorized approval %s: %v", subject, err)
		}
	}
	x.change("revoke", 1, "admin")
	if p := x.read(); p.State != "revoked" {
		t.Fatalf("revoke pending=%+v", p)
	}
	history, err := x.db.InvestigationHistory(ctx, x.c.ID, 0)
	if err != nil || history[0].Action != "revoke" || history[0].Reason != "private revoke" || history[0].Due != x.c.Due || history[0].Exceptions[x.target.Finding.ID].State(x.at) != "revoked" {
		t.Fatalf("case=%+v err=%v", history, err)
	}
	x.c = history[0]
	x.caseChange(InvestigationChange{Action: "exception", Approver: "other", Evidence: "DEC-3", Control: "test", Review: "review", Until: x.at.Add(time.Hour)})
	x.change("request", 2, "analyst")
	approved := x.change("approve", 3, "admin")
	before := previewDatabaseState(t, x.db)
	for _, failure := range []string{"permission", "expiry", "audit", "stale", "reason", "subject", "session"} {
		a, cmd := x.access("admin"), x.command("revoke", 4)
		switch failure {
		case "permission", "expiry":
			n := 0
			a.Recheck = func(string) (*webauth.Policy, time.Time, error) {
				n++
				if n == 2 {
					if failure == "permission" {
						return nil, x.at, nil
					}
					return x.policy, approved.Period.Until, nil
				}
				return x.policy, x.at, nil
			}
		case "audit":
			a.DecisionID = approved.DecisionID
		case "stale":
			cmd.ExpectedRevision--
		case "reason":
			cmd.Reason = " "
		case "subject":
			a = x.access("analyst")
		case "session":
			a.Principal.Revoked = true
		}
		if _, err := x.db.ReviewFindingException(ctx, cmd, a); err == nil {
			t.Fatalf("accepted %s", failure)
		}
		if after := previewDatabaseState(t, x.db); !reflect.DeepEqual(after, before) {
			t.Fatalf("%s changed state", failure)
		}
	}
	x.change("revoke", 4, "admin")
	if err := x.triage("", 0); err != nil {
		t.Fatal(err)
	}
	if err := x.triage(approved.DecisionID, 1); !errors.Is(err, findingtriage.ErrException) {
		t.Fatalf("revoked: %v", err)
	}
	for _, q := range []string{"DELETE FROM exception_reviews", "UPDATE exception_reviews SET revision=revision"} {
		if _, err := x.db.db.Exec(q); err == nil {
			t.Fatalf("mutable history: %s", q)
		}
	}
}

func TestExceptionReviewPendingChangesAndCaseRevocation(t *testing.T) {
	x := newReviewFixture(t)
	ctx := t.Context()
	x.change("request", 0, "analyst")
	x.at = x.at.Add(time.Minute)
	x.observe("open", model.SeverityCritical)
	if _, err := x.db.ReviewFindingException(ctx, x.command("approve", 1), x.access("admin")); err == nil {
		t.Fatal("changed request approved")
	}
	x.change("request", 1, "analyst")
	x.caseChange(InvestigationChange{Action: "update", Owner: "team-2"})
	if p := x.read(); p.State != "review_required" || p.Cause != "case_changed" {
		t.Fatalf("stuck pending: %+v", p)
	}
	x.change("request", 2, "analyst")
	x.change("reject", 3, "admin")
	if p := x.read(); p.State != "rejected" {
		t.Fatalf("rejection=%+v", p)
	}
	x.change("request", 4, "analyst")
	app := x.change("approve", 5, "admin")
	x.caseChange(InvestigationChange{Action: "revoke"})
	if p := x.read(); p.State != "revoked" {
		t.Fatalf("case revocation=%+v", p)
	}
	x.caseChange(InvestigationChange{Action: "exception", Approver: app.Period.Approver, Evidence: app.Period.Evidence, Review: app.Period.Review, Control: app.Period.Control, Until: app.Period.Until})
	if p := x.read(); p.Cause != "period_replaced" {
		t.Fatalf("recreated period=%+v", p)
	}
}

func TestExceptionReviewRechecksApproverBeforeTriageCommit(t *testing.T) {
	x := newReviewFixture(t)
	ctx := t.Context()
	x.change("request", 0, "analyst")
	app := x.change("approve", 1, "admin")
	if err := x.triage("", 0); err != nil {
		t.Fatal(err)
	}
	scope := "asset:" + x.target.Asset.ID
	reduced, err := webauth.NewPolicy("test", []webauth.Grant{
		{Subject: "analyst", Scope: scope, Role: webauth.Analyst},
		{Subject: "admin", Scope: scope, Role: webauth.Analyst},
	})
	if err != nil {
		t.Fatal(err)
	}
	a := x.access("analyst")
	lookups := 0
	a.Recheck = func(string) (*webauth.Policy, time.Time, error) {
		lookups++
		if lookups == 4 {
			x.policy = reduced
		}
		return x.policy, x.at, nil
	}
	before := previewDatabaseState(t, x.db)
	_, err = x.db.WriteFindingTriage(ctx, findingtriage.Command{ID: "accept", FindingID: x.target.Finding.ID, Owner: "team", Reason: "explicit", ExpectedRevision: 1, To: model.TriageStatusRiskAccepted, ExceptionID: app.DecisionID}, a)
	if !errors.Is(err, findingtriage.ErrException) || lookups != 4 || !reflect.DeepEqual(before, previewDatabaseState(t, x.db)) {
		t.Fatalf("approver loss: %v at lookup %d", err, lookups)
	}
	if p := x.read(); p.State != "review_required" || p.Cause != "reviewer_changed" {
		t.Fatalf("reviewer role lost: %+v", p)
	}
	if req := x.change("request", 2, "analyst"); req.Trigger != "reviewer_changed" {
		t.Fatalf("unexpected trigger %s", req.Trigger)
	}
}
