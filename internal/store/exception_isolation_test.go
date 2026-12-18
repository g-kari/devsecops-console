package store

import (
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/adapter"
	"github.com/g-kari/dependabot-alert-notice/internal/findingtriage"
	"github.com/g-kari/dependabot-alert-notice/internal/model"
	"github.com/g-kari/dependabot-alert-notice/internal/scoring"
	"github.com/g-kari/dependabot-alert-notice/internal/trivyartifact"
)

func (x *reviewFixture) dependabot(repo string, number int) model.SecurityFinding {
	x.t.Helper()
	rec := phase0Record()
	rec.Alert.Repo, rec.Alert.Number = repo, number
	rec.State = model.AlertStatePending
	rec.NotifiedAt = x.at
	if !x.db.SaveObserved(rec) {
		x.t.Fatal("seed Dependabot")
	}
	normalized, err := adapter.NormalizeDependabot(*rec, "synthetic", x.at)
	if err != nil {
		x.t.Fatal(err)
	}
	d, err := x.db.GetFindingDetail(x.t.Context(), normalized.Finding.ID)
	if err != nil || len(d.Observations) != 1 {
		x.t.Fatalf("detail: %+v %v", d, err)
	}
	// The legacy projection samples its own clock. Freeze review time after
	// that observation, then advance it explicitly for every boundary.
	x.at = d.Observations[0].ObservedAt.Add(time.Minute)
	return model.SecurityFinding{Asset: d.Asset, Finding: d.Finding.Finding, Observation: d.Observations[0]}
}

func TestExceptionReviewKeepsDeadlinesWorkflowAndBatches(t *testing.T) {
	x := newReviewFixture(t)
	ctx := t.Context()
	x.target = x.dependabot("api", 7)
	x.createCase(x.target.Finding.ID)
	key := "cve:" + x.target.Finding.VulnerabilityID
	evaluate := func(repo, priority string) *DeadlineRecord {
		t.Helper()
		score := model.ScoreResult{ModelVersion: scoring.ModelVersion(), Priority: priority, Status: "provisional"}
		candidate := scoring.Deadline(nil, score, x.at, scoring.BusinessCalendar{})
		d, err := x.db.SaveRiskEvaluation(ctx, "profile-"+repo, "org/"+repo, key, priority, model.ScoreInput{At: x.at}, score, candidate, false)
		if err != nil || d == nil {
			t.Fatalf("risk: %+v %v", d, err)
		}
		return d
	}
	first := evaluate("api", "today")
	due := x.at.Add(10 * time.Minute)
	for _, scope := range []string{"slack", "discord"} {
		if err := x.db.ScheduleNotification(scope, scope+"-id", "org", "api", "digest", due); err != nil {
			t.Fatal(err)
		}
	}
	before := previewDatabaseState(t, x.db)
	assertUnchanged := func(want map[string][]string, tables ...string) {
		t.Helper()
		after := previewDatabaseState(t, x.db)
		for _, name := range tables {
			if len(want[name]) == 0 || !reflect.DeepEqual(want[name], after[name]) {
				t.Fatalf("%s missing or changed", name)
			}
		}
	}
	x.change("request", 0, "analyst")
	x.change("approve", 1, "admin")
	x.at = due
	if _, err := x.db.GetFindingPreviewSnapshot(ctx, x.target.Finding.ID, x.at); err != nil {
		t.Fatal(err)
	}
	assertUnchanged(before, "notification_batches", "alert_records", "score_history", "risk_deadlines", "investigation_revisions", "findings", "observations")
	evaluate("other", "incident")
	if p := x.read(); p.State != "approved" {
		t.Fatalf("foreign risk crossed repository: %+v", p)
	}
	short := evaluate("api", "immediate")
	if !short.DueAt.Before(first.DueAt) {
		t.Fatal("approved exception blocked normal escalation")
	}
	repeated := evaluate("api", "today")
	if !repeated.DueAt.Equal(short.DueAt) || repeated.Episode != first.Episode {
		t.Fatalf("normal reevaluation extended deadline: %+v", repeated)
	}
	if p := x.read(); p.Cause != "risk_changed" {
		t.Fatalf("missed transient escalation: %+v", p)
	}
	risk := previewDatabaseState(t, x.db)
	x.change("request", 2, "analyst")
	x.change("approve", 3, "admin")
	x.at = x.c.Due
	if !x.c.Overdue(x.at) || x.read().State != "approved" {
		t.Fatal("deadline stopped during exception")
	}
	x.change("revoke", 4, "admin")
	assertUnchanged(before, "notification_batches", "alert_records", "findings", "observations")
	assertUnchanged(risk, "score_history", "risk_deadlines")
	for _, scope := range []string{"slack", "discord"} {
		batches, err := x.db.DueNotifications(scope, due)
		if err != nil || len(batches) != 1 || batches[0].Key != scope+"-id" || batches[0].Fingerprint != "digest" {
			t.Fatalf("%s due: %+v %v", scope, batches, err)
		}
	}
	history, err := x.db.InvestigationHistory(ctx, x.c.ID, 0)
	if err != nil || history[0].Due != x.c.Due || !history[0].Overdue(x.at) {
		t.Fatalf("case deadline changed: %+v %v", history, err)
	}
}

func TestExceptionReviewSameCVECannotAuthorizeAnotherTarget(t *testing.T) {
	x := newReviewFixture(t)
	ctx := t.Context()
	first := x.dependabot("api", 7)
	sibling := x.dependabot("api", 8)
	foreign := x.dependabot("worker", 7)
	x.target = first
	x.createCase(first.Finding.ID, foreign.Finding.ID)
	if _, err := x.db.ReviewFindingException(ctx, x.command("request", 0), x.access("analyst")); !errors.Is(err, findingtriage.ErrUnauthorized) {
		t.Fatalf("partial grants: %v", err)
	}
	if _, err := x.db.FindingExceptionHistory(ctx, x.c.ID, first.Finding.ID, 0, x.access("admin")); !errors.Is(err, findingtriage.ErrUnauthorized) {
		t.Fatalf("private notes: %v", err)
	}
	x.createCase(first.Finding.ID)
	x.change("request", 0, "analyst")
	approved := x.change("approve", 1, "admin")
	x.createCase(first.Finding.ID)
	if _, err := x.db.ReviewFindingException(ctx, x.command("request", 2), x.access("analyst")); !errors.Is(err, findingtriage.ErrException) {
		t.Fatalf("overlap across cases: %v", err)
	}
	for _, other := range []model.SecurityFinding{sibling, foreign} {
		x.target = other
		x.createCase(other.Finding.ID)
		if err := x.triage("", 0); err != nil {
			t.Fatal(err)
		}
		if err := x.triage(approved.DecisionID, 1); !errors.Is(err, findingtriage.ErrException) {
			t.Fatalf("%s reused approval: %v", other.Observation.SourceFindingID, err)
		}
	}
}

func TestExceptionReviewCIRepositoryChangeStaysInvalid(t *testing.T) {
	x := newReviewFixture(t)
	importCI := func(repo string, seq int64) {
		t.Helper()
		run, item := importFixture()
		x.at = x.at.Add(time.Minute)
		run.TrivyCI = model.TrivyCIProvenance{Repository: repo, Commit: strings.Repeat("ab", 20), WorkflowID: 51, RunID: seq, RunAttempt: 1, ArtifactID: 73, Target: "image", ScannerVersion: "v0.68.1"}
		run.ID = trivyartifact.IngestRunID(run.Scope, run.TrivyCI)
		run.StartedAt, run.FinishedAt = x.at, &x.at
		item.Observation.ID = fmt.Sprintf("00000000-0000-8000-8000-%012d", seq)
		item.Observation.IngestRunID, item.Observation.ObservedAt = run.ID, x.at
		item.Finding.FirstSeen, item.Finding.LastSeen = x.at, x.at
		if _, err := x.db.ImportSecurityFindings(t.Context(), run, []model.SecurityFinding{item}); err != nil {
			t.Fatal(err)
		}
		x.target = item
	}
	importCI("org/api", 72)
	x.createCase(x.target.Finding.ID)
	x.change("request", 0, "analyst")
	approved := x.change("approve", 1, "admin")
	if err := x.triage("", 0); err != nil {
		t.Fatal(err)
	}
	importCI("org/other", 73)
	importCI("org/api", 74)
	if p := x.read(); p.Cause != "target_changed" {
		t.Fatalf("repository change lost: %+v", p)
	}
	if err := x.triage(approved.DecisionID, 1); !errors.Is(err, findingtriage.ErrException) {
		t.Fatalf("reused CI approval: %v", err)
	}
}

func TestExceptionReviewConcurrentApproval(t *testing.T) {
	x := newReviewFixture(t)
	x.change("request", 0, "analyst")
	cmd := x.command("approve", 1)
	errs := make(chan error, 8)
	for range cap(errs) {
		a := x.access("admin")
		go func() {
			_, err := x.db.ReviewFindingException(t.Context(), cmd, a)
			errs <- err
		}()
	}
	success := 0
	for range cap(errs) {
		err := <-errs
		if err == nil {
			success++
		} else if !errors.Is(err, findingtriage.ErrStaleRevision) {
			t.Fatalf("concurrent review: %v", err)
		}
	}
	if success != 1 || len(x.read().Entries) != 2 {
		t.Fatalf("committed %d approvals", success)
	}
}
