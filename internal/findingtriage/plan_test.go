package findingtriage

import (
	"errors"
	"testing"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/model"
	"github.com/g-kari/dependabot-alert-notice/internal/webauth"
)

var now = time.Date(2026, 12, 8, 18, 0, 0, 0, time.UTC)

func fixture(t *testing.T) Input {
	t.Helper()
	p, err := webauth.NewPolicy("issuer", []webauth.Grant{
		{Subject: "analyst", Scope: "asset:one", Role: webauth.Analyst},
		{Subject: "analyst-other", Scope: "asset:one", Role: webauth.Analyst},
		{Subject: "admin-elsewhere", Scope: "asset:two", Role: webauth.Admin},
		{Subject: "viewer", Scope: "asset:one", Role: webauth.Viewer},
	})
	if err != nil {
		t.Fatal(err)
	}
	return Input{
		Now: now, Policy: p, Principal: webauth.SessionSnapshot{Provider: webauth.Provider, Issuer: "issuer", Subject: "analyst", AuthenticatedAt: now.Add(-time.Minute), ExpiresAt: now.Add(time.Minute)},
		Current: Snapshot{FindingID: "finding-one", Scope: "asset:one", Status: model.TriageStatusNew},
		Command: Command{ID: "command-one", FindingID: "finding-one", Owner: "team-a", To: model.TriageStatusTriaged, Reason: "Assigned to the service owner."},
		Prior:   ReceiptLookup{Complete: true},
	}
}

func TestPlanTransitionProducesDetachedAuditAndReplay(t *testing.T) {
	in := fixture(t)
	got, err := Plan(in)
	if err != nil || got.Change == nil || got.Replay != nil {
		t.Fatalf("Plan() = %+v, %v; want only a change candidate", got, err)
	}
	change := got.Change
	if change.After.Owner != in.Command.Owner || change.Audit.Owner != in.Command.Owner {
		t.Fatal("assignment missing from snapshot or history")
	}
	if change.Before != in.Current || change.After.Status != model.TriageStatusTriaged || change.After.Revision != 1 || !change.After.UpdatedAt.Equal(now) || change.Audit.Actor != "analyst" || change.Audit.Reason != in.Command.Reason || change.Receipt.NewRevision != 1 {
		t.Fatalf("candidate = %+v; want detached next revision and trusted audit", change)
	}
	if in.Current.Revision != 0 || in.Current.Status != model.TriageStatusNew {
		t.Fatal("planning changed the input state")
	}
	in.Current = change.After
	in.Prior.Receipt = &change.Receipt // Simulate an already committed write acknowledged by readback.
	in.Now = in.Now.Add(time.Second)
	got, err = Plan(in)
	if err != nil || got.Change != nil || got.Replay == nil || *got.Replay != change.Receipt {
		t.Fatalf("retry = %+v, %v; want existing receipt with no proposed write", got, err)
	}
	in.Current.Status, in.Current.Revision = model.TriageStatusInProgress, 2
	if got, err = Plan(in); err != nil || got.Replay == nil || got.Change != nil {
		t.Fatalf("retry after later transition = %+v, %v; want existing receipt only", got, err)
	}
	for _, mutate := range []func(*Input){
		func(i *Input) { i.Command.Reason = "A different decision." },
		func(i *Input) { i.Command.Owner = "team-b" },
		func(i *Input) { i.Command.ExpectedRevision++ },
		func(i *Input) { i.Principal.Subject = "analyst-other" },
	} {
		other := in
		mutate(&other)
		if got, err = Plan(other); !errors.Is(err, ErrIdempotencyConflict) || got != (Decision{}) {
			t.Fatalf("same key with different request/actor = %+v, %v; want conflict only", got, err)
		}
	}
	in.Principal.Revoked = true
	if got, err = Plan(in); !errors.Is(err, ErrUnauthorized) || got != (Decision{}) {
		t.Fatalf("revoked replay = %+v, %v; want unauthorized without receipt", got, err)
	}
}

func TestPlanFailsClosedOnInsufficientEvidence(t *testing.T) {
	for _, tt := range []struct {
		name   string
		mutate func(*Input)
		want   error
	}{
		{"none", func(i *Input) { i.Policy = nil }, ErrUnauthorized},
		{"viewer", func(i *Input) { i.Principal.Subject = "viewer" }, ErrUnauthorized},
		{"foreign scope admin", func(i *Input) { i.Principal.Subject = "admin-elsewhere" }, ErrUnauthorized},
		{"unverified", func(i *Input) { i.Principal = webauth.SessionSnapshot{} }, ErrUnauthorized},
		{"target mismatch", func(i *Input) { i.Command.FindingID = "finding-two" }, ErrInvalidCommand},
		{"unverified receipt absence", func(i *Input) { i.Prior.Complete = false }, ErrReceiptUnavailable},
		{"wrong receipt lookup", func(i *Input) { i.Prior.Receipt = &Receipt{CommandID: "other-id"} }, ErrReceiptUnavailable},
		{"stale revision", func(i *Input) { i.Command.ExpectedRevision = 5 }, ErrStaleRevision},
		{"unknown local status", func(i *Input) { i.Command.To = "resolved" }, ErrInvalidCommand},
		{"same status without receipt", func(i *Input) { i.Command.To = model.TriageStatusNew }, ErrTransition},
		{"no reason", func(i *Input) { i.Command.Reason = " " }, ErrInvalidCommand},
		{"no owner", func(i *Input) { i.Command.Owner = "" }, ErrInvalidCommand},
		{"unsafe owner", func(i *Input) { i.Command.Owner = "team\nb" }, ErrInvalidCommand},
		{"unexpected evidence", func(i *Input) { i.Command.EvidenceRef = "proof" }, ErrInvalidCommand},
		{"skip triage", func(i *Input) { i.Command.To = model.TriageStatusClosed; i.Command.EvidenceRef = "review-1" }, ErrTransition},
	} {
		t.Run(tt.name, func(t *testing.T) {
			in := fixture(t)
			tt.mutate(&in)
			if got, err := Plan(in); !errors.Is(err, tt.want) || got != (Decision{}) {
				t.Fatalf("Plan() = %+v, %v; want no change and %v", got, err, tt.want)
			}
		})
	}
}

func TestRiskAcceptanceRequiresCurrentIndependentExceptionAndReason(t *testing.T) {
	in := fixture(t)
	in.Current.Status, in.Current.Revision, in.Current.UpdatedAt = model.TriageStatusTriaged, 1, now.Add(-time.Second)
	in.Current.Owner = "team-a"
	in.Command.ExpectedRevision, in.Command.To, in.Command.ExceptionID = 1, model.TriageStatusRiskAccepted, "exception-one"
	evidence := ApprovedException{ID: "exception-one", FindingID: "finding-one", Scope: "asset:one", EffectiveAt: now, ExpiresAt: now.Add(time.Hour)}
	for _, tt := range []struct {
		name   string
		mutate func(*Input, *ApprovedException)
		want   error
	}{
		{"active exact exception", func(*Input, *ApprovedException) {}, nil},
		{"no reliable exception", func(i *Input, _ *ApprovedException) { i.Exception = nil }, ErrException},
		{"expiration equality", func(_ *Input, e *ApprovedException) { e.EffectiveAt, e.ExpiresAt = now.Add(-time.Minute), now }, ErrException},
		{"revoked", func(_ *Input, e *ApprovedException) { e.Revoked = true }, ErrException},
		{"different finding", func(_ *Input, e *ApprovedException) { e.FindingID = "finding-two" }, ErrException},
		{"different scope", func(_ *Input, e *ApprovedException) { e.Scope = "asset:two" }, ErrException},
		{"different exception", func(_ *Input, e *ApprovedException) { e.ID = "exception-two" }, ErrException},
		{"reason required", func(i *Input, _ *ApprovedException) { i.Command.Reason = "" }, ErrInvalidCommand},
	} {
		t.Run(tt.name, func(t *testing.T) {
			input, approved := in, evidence
			input.Exception = &approved
			tt.mutate(&input, &approved)
			got, err := Plan(input)
			if !errors.Is(err, tt.want) {
				t.Fatalf("Plan() = %+v, %v; want %v", got, err, tt.want)
			}
			if tt.want == nil && (got.Change == nil || got.Change.After.Status != model.TriageStatusRiskAccepted || got.Change.After.ExceptionID != "exception-one") {
				t.Fatalf("risk acceptance = %+v; want candidate with approved exception reference", got)
			}
			if tt.want != nil && got != (Decision{}) {
				t.Fatalf("rejected risk acceptance returned a decision: %+v", got)
			}
		})
	}
}

func TestCloseAndReopenAreOnlyLocalDecisions(t *testing.T) {
	in := fixture(t)
	in.Current.Status, in.Current.Revision, in.Current.UpdatedAt = model.TriageStatusInProgress, 3, now.Add(-time.Minute)
	in.Current.Owner = "team-a"
	in.Command.ExpectedRevision, in.Command.To = 3, model.TriageStatusClosed
	in.Command.EvidenceRef = "review-1"
	in.Command.Reason = ""
	if got, err := Plan(in); !errors.Is(err, ErrInvalidCommand) || got != (Decision{}) {
		t.Fatalf("closure without reason = %+v, %v; want refused", got, err)
	}
	in.Command.Reason = "Local review is complete; detector remains unchanged."
	in.Command.EvidenceRef = ""
	if _, err := Plan(in); !errors.Is(err, ErrInvalidCommand) {
		t.Fatalf("closure without evidence = %v, want refused", err)
	}
	in.Command.EvidenceRef = "review-1"
	closed, err := Plan(in)
	if err != nil || closed.Change == nil || closed.Change.After.Status != model.TriageStatusClosed || closed.Change.Audit.From != model.TriageStatusInProgress || closed.Change.Audit.EvidenceRef != "review-1" {
		t.Fatalf("closure = %+v, %v; want only local change", closed, err)
	}
	in.Current, in.Command.ID = closed.Change.After, "command-reopen"
	in.Command.ExpectedRevision, in.Command.To = 4, model.TriageStatusTriaged
	in.Command.EvidenceRef = ""
	in.Command.Reason = "Further local investigation is required."
	reopened, err := Plan(in)
	if err != nil || reopened.Change == nil || reopened.Change.After.Status != model.TriageStatusTriaged || reopened.Change.After.Revision != 5 {
		t.Fatalf("reopen = %+v, %v; want triaged at revision 5", reopened, err)
	}
	in.Command.ExpectedRevision--
	if got, err := Plan(in); !errors.Is(err, ErrStaleRevision) || got != (Decision{}) {
		t.Fatalf("stale new key = %+v, %v; want no second change", got, err)
	}
}
