package web

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/findingtriage"
	"github.com/g-kari/dependabot-alert-notice/internal/store"
	"github.com/g-kari/dependabot-alert-notice/internal/webauth"
)

func triageForm(f *accessFixture, key, revision, status string) url.Values {
	return url.Values{
		"csrf_token": {f.session.token()}, "command_id": {key}, "revision": {revision},
		"status": {status}, "owner": {"team-local"}, "reason": {"verified locally"},
	}
}

func newTriageServer(t *testing.T) (*Server, *accessFixture, string, string) {
	t.Helper()
	s, db := newFindingsAPITestServer(t)
	id := seedConsoleDependabot(t, db, "triage", 1, "CVE-2099-0001")
	detail, err := db.GetFindingDetail(t.Context(), id)
	if err != nil {
		t.Fatal(err)
	}
	scope := "asset:" + detail.Asset.ID
	return s, newAccessFixture(t, scope, webauth.Analyst), "/api/v1/findings/" + id + "/triage", scope
}

func TestWebAccessTriageAuthorizationAndReplay(t *testing.T) {
	s, f, path, scope := newTriageServer(t)
	h := s.protectedHandler(s.routes(), f.gate)
	first := func() url.Values { return triageForm(f, "start", "0", "triaged") }
	// The ordinary local router has no triage API, even with synthetic credentials.
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, f.request("POST", path, first()))
	if w.Code != 405 {
		t.Fatalf("ordinary handler: %d", w.Code)
	}
	f.grant(t, scope, webauth.Viewer)
	serveAccess(t, h, f.request("GET", path, nil), 403)
	serveAccess(t, h, f.request("POST", path, first()), 403)
	f.grant(t, scope, webauth.Analyst)
	for _, field := range []string{"scope", "actor", "role", "finding_id", "source_status", "approval", "ai_decision", "exception_approved", "owner"} {
		form := first()
		form.Add(field, "forged")
		serveAccess(t, h, f.request("POST", path, form), 400)
	}
	serveAccess(t, h, f.request("POST", path+"?reason=forged", first()), 400)
	serveAccess(t, h, f.request("POST", path, triageForm(f, "start", "", "triaged")), 400)
	r := f.request("POST", path, first())
	r.Header.Del("Origin")
	serveAccess(t, h, r, 403)
	bad := f.gate
	bad.audit = func(webDecision) error { return errors.New("audit offline") }
	serveAccess(t, s.protectedHandler(s.routes(), bad), f.request("POST", path, first()), 503)
	revoked := f.gate
	lookups := 0
	revoked.lookup = func(key [32]byte) (*webSession, *webauth.Policy) {
		lookups++
		if lookups == 4 {
			return nil, nil
		}
		return f.gate.lookup(key)
	}
	serveAccess(t, s.protectedHandler(s.routes(), revoked), f.request("POST", path, first()), 403)
	get := func(suffix string) store.FindingTriagePage {
		t.Helper()
		body := serveAccess(t, h, f.request("GET", path+suffix, nil), 200).Body.Bytes()
		var page struct {
			store.FindingTriagePage
			Token string `json:"csrf_token"`
		}
		if err := json.Unmarshal(body, &page); err != nil || page.Token == "" || page.Token != f.session.token() {
			t.Fatalf("read triage %s, %v", body, err)
		}
		return page.FindingTriagePage
	}
	if page := get(""); page.Revision != 0 || len(page.Entries) != 0 || page.Status != "new" {
		t.Fatalf("denied writes persisted=%+v", page)
	}
	applied := serveAccess(t, h, f.request("POST", path, first()), 200).Body.String()
	decisionID := f.events[len(f.events)-1].id
	if strings.Contains(applied, "verified locally") || strings.Contains(applied, "team-local") || !strings.Contains(applied, `"revision":1`) {
		t.Fatalf("unexpected receipt: %s", applied)
	}
	f.now = f.now.Add(time.Second)
	retry := serveAccess(t, h, f.request("POST", path, first()), 200).Body.String()
	if retry != applied {
		t.Fatalf("retry=%s want %s", retry, applied)
	}
	for _, field := range []string{"owner", "reason"} {
		form := first()
		form.Set(field, "changed")
		serveAccess(t, h, f.request("POST", path, form), 409)
	}
	serveAccess(t, h, f.request("POST", path, triageForm(f, "next", "0", "in_progress")), 409)
	closeForm := triageForm(f, "close", "1", "closed")
	serveAccess(t, h, f.request("POST", path, closeForm), 400)
	closeForm.Set("evidence_ref", "proof-1")
	closeForm.Set("csrf_token", f.session.token())
	serveAccess(t, h, f.request("POST", path, closeForm), 200)
	serveAccess(t, h, f.request("POST", path, triageForm(f, "skip", "2", "in_progress")), 409)
	serveAccess(t, h, f.request("POST", path, triageForm(f, "reopen", "2", "triaged")), 200)
	page := get("")
	if page.Status != "triaged" || page.Revision != 3 || len(page.Entries) != 3 || page.Entries[1].EvidenceRef != "proof-1" || page.Entries[2].DecisionID != decisionID {
		t.Fatalf("unexpected history: %+v", page)
	}
	if previous := get("?before=3"); previous.Revision != 3 || len(previous.Entries) != 2 || previous.Entries[0].Revision != 2 {
		t.Fatalf("unexpected previous page: %+v", previous)
	}
	serveAccess(t, h, f.request("GET", path+"?before=2&before=3", nil), 400)
	detail := serveAccess(t, h, f.request("GET", strings.TrimSuffix(path, "/triage"), nil), 200).Body.String()
	for _, private := range []string{"team-local", "verified locally", "proof-1", f.proof.subject, f.cookie.Value} {
		if strings.Contains(detail, private) {
			t.Fatalf("ordinary detail leaked %q", private)
		}
	}
}

func TestWebAccessTriageRiskAcceptanceRequiresIndependentApproval(t *testing.T) {
	s, f, path, scope := newTriageServer(t)
	id := strings.TrimSuffix(strings.TrimPrefix(path, "/api/v1/findings/"), "/triage")
	h := s.protectedHandler(s.routes(), f.gate)
	// A case note is a local record even if it names an approver and is in
	// period. Neither it nor the supplied reference is a verified decision.
	c, err := s.store.RecordInvestigation(t.Context(), store.InvestigationChange{
		Action: "create", Actor: "operator", Findings: []string{id}, Name: "sample", Owner: "case-owner",
		Reason: "group", Due: f.now.Add(time.Hour),
	}, f.now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.store.RecordInvestigation(t.Context(), store.InvestigationChange{
		Action: "exception", ID: c.ID, Revision: c.Revision, Actor: "operator", Target: id, Approver: "reviewer",
		Evidence: "exc-1", Reason: "recorded", Control: "restricted", Review: "recheck", Until: c.Due,
	}, f.now); err != nil {
		t.Fatal(err)
	}
	serveAccess(t, h, f.request("POST", path, triageForm(f, "start", "0", "triaged")), 200)
	risk := func() *http.Request {
		form := triageForm(f, "risk", "1", "risk_accepted")
		form.Set("exception_id", "exc-1")
		return f.request("POST", path, form)
	}
	serveAccess(t, h, risk(), 403)
	ev := findingtriage.ApprovedException{ID: "exc-1", FindingID: id, Scope: scope, EffectiveAt: f.now, ExpiresAt: f.now.Add(time.Second)}
	for _, change := range []func(*findingtriage.ApprovedException){
		func(e *findingtriage.ApprovedException) { e.Revoked = true },
		func(e *findingtriage.ApprovedException) { e.Scope = "asset:other" },
		func(e *findingtriage.ApprovedException) { e.ID = "other" },
		func(e *findingtriage.ApprovedException) { e.FindingID = "other" },
		func(e *findingtriage.ApprovedException) { e.ExpiresAt = f.now },
		func(e *findingtriage.ApprovedException) { e.EffectiveAt = f.now.Add(time.Nanosecond) },
		func(e *findingtriage.ApprovedException) { e.ExpiresAt = e.ExpiresAt.Add(time.Minute) },
	} {
		g := f.gate
		calls := 0
		g.exception = func(_, _, _ string) (findingtriage.ApprovedException, error) {
			calls++
			current := ev
			if calls == 2 {
				change(&current)
			}
			return current, nil
		}
		serveAccess(t, s.protectedHandler(s.routes(), g), risk(), 403)
		if calls != 2 {
			t.Fatalf("approval checked %d times, want final recheck", calls)
		}
	}
	g := f.gate
	g.exception = func(key, target, asset string) (findingtriage.ApprovedException, error) {
		if key != ev.ID || target != id || asset != scope {
			return findingtriage.ApprovedException{}, errors.New("wrong approval lookup")
		}
		return ev, nil
	}
	applied := serveAccess(t, s.protectedHandler(s.routes(), g), risk(), 200).Body.String()
	f.now = ev.ExpiresAt
	if retry := serveAccess(t, h, risk(), 200).Body.String(); retry != applied {
		t.Fatalf("expired approval replay=%s, want original receipt %s", retry, applied)
	}
	page, err := s.store.FindingTriageHistory(t.Context(), id, scope, 0)
	if err != nil || page.Revision != 2 || len(page.Entries) != 2 || page.Entries[0].ExceptionID != ev.ID ||
		page.Entries[0].ExceptionEnd != ev.ExpiresAt.Format(time.RFC3339Nano) {
		t.Fatalf("risk history=%+v err=%v", page, err)
	}
	serveAccess(t, h, f.request("POST", path, triageForm(f, "reopen", "2", "triaged")), 200)
}
