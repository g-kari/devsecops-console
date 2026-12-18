package web

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/model"
	"github.com/g-kari/dependabot-alert-notice/internal/store"
	"github.com/g-kari/dependabot-alert-notice/internal/webauth"
)

func investigationGrants(t *testing.T, f *accessFixture, roles map[string]webauth.Role) {
	t.Helper()
	var grants []webauth.Grant
	for asset, role := range roles {
		grants = append(grants, webauth.Grant{Subject: f.proof.subject, Scope: "asset:" + asset, Role: role})
	}
	policy, err := webauth.NewPolicy(f.proof.issuer, grants)
	if err != nil {
		t.Fatal(err)
	}
	f.policy = policy
}

func TestWebAccessInvestigationTimelineAndScope(t *testing.T) {
	s, db := newFindingsAPITestServer(t)
	ctx := t.Context()
	a := seedConsoleDependabot(t, db, "service", 1, "CVE-2099-0001")
	b, native := seedConsoleTrivy(t, db)
	detail := func(id string) store.FindingDetail {
		t.Helper()
		d, err := db.GetFindingDetail(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	first, second := detail(a), detail(b)
	if first.Asset.ID == second.Asset.ID || first.Finding.SourceFindingID != "example/service:1" || second.Finding.SourceFindingID != native {
		t.Fatal("expected independent assets and native IDs")
	}
	f := newAccessFixture(t, "console", webauth.Admin)
	h := s.protectedHandler(s.routes(), f.gate)
	path := "/api/v1/findings/" + a + "/cases"
	post := func(path string, form url.Values, want int) *httptest.ResponseRecorder {
		t.Helper()
		form.Set("csrf_token", f.session.token())
		return serveAccess(t, h, f.request("POST", path, form), want)
	}
	create := url.Values{"action": {"create"}, "finding_id": {a, b}, "owner": {"private-owner"},
		"reason": {"private-reason"}, "name": {"private-name"}, "due": {f.now.Add(time.Hour).Format(time.RFC3339)}}
	post(path, create, 403)
	f.grant(t, "asset:"+first.Asset.ID, webauth.Analyst)
	post(path, create, 403)
	roles := map[string]webauth.Role{first.Asset.ID: webauth.Analyst, second.Asset.ID: webauth.Admin}
	investigationGrants(t, f, roles)
	create.Set("actor", "forged")
	post(path, create, 400)
	create.Del("actor")
	create.Set("csrf_token", f.session.token())
	missingOrigin := f.request("POST", path, create)
	missingOrigin.Header.Del("Origin")
	serveAccess(t, h, missingOrigin, 403)
	w := post(path, create, 200)
	var saved store.Investigation
	if err := json.Unmarshal(w.Body.Bytes(), &saved); err != nil || saved.Revision != 1 || saved.ID == "" {
		t.Fatalf("create=%s err=%v", w.Body, err)
	}
	decision := f.events[len(f.events)-1]
	if decision.target != webDigest(path) || decision.operation != webauth.Investigate {
		t.Fatalf("missing authorized entry in audit: %+v", decision)
	}
	serveAccess(t, h, f.request("POST", path, create), 403)
	history := path + "/" + saved.ID
	comment := url.Values{"action": {"comment"}, "revision": {"1"}, "reason": {"private-comment"}}
	roles[second.Asset.ID] = webauth.Viewer
	investigationGrants(t, f, roles)
	serveAccess(t, h, f.request("GET", history, nil), 403)
	post(history, comment, 403)
	denied := f.events[len(f.events)-1]
	if denied.id != f.events[len(f.events)-2].id || denied.result != "investigation_denied" || denied.target != webDigest(history) {
		t.Fatalf("missing denial in audit: %+v", denied)
	}
	f.grant(t, "asset:"+first.Asset.ID, webauth.Viewer)
	summary := serveAccess(t, h, f.request("GET", path, nil), 200).Body.String()
	if !strings.Contains(summary, saved.ID) || strings.Contains(summary, "private-") || strings.Contains(summary, b) || strings.Contains(summary, native) {
		t.Fatalf("unexpected summary: %s", summary)
	}
	serveAccess(t, h, f.request("GET", history, nil), 403)
	post(history, comment, 403)
	roles[second.Asset.ID] = webauth.Analyst
	investigationGrants(t, f, roles)
	for _, invalid := range []url.Values{
		{"action": {"revoke"}, "revision": {"1"}, "reason": {"no web approvals"}},
		{"action": {"decision"}, "revision": {"1"}, "reason": {"no evidence"}},
		{"action": {"comment"}, "revision": {"1"}, "reason": {"first", "second"}},
		{"action": {"comment"}, "revision": {"1"}, "reason": {"private-comment"}, "status": {"closed"}},
		{"action": {"comment"}, "revision": {"1"}, "reason": {"control\ncharacter"}},
	} {
		post(history, invalid, 400)
	}
	post(history, comment, 200)
	post(history, comment, 409)
	post(history, url.Values{"action": {"decision"}, "revision": {"2"}, "reason": {"private-decision"}, "evidence_ref": {"ticket-1"}}, 200)
	post(history, url.Values{"action": {"detach"}, "revision": {"3"}, "reason": {"unrelated"}, "target": {b}}, 200)
	post(history, url.Values{"action": {"detach"}, "revision": {"4"}, "reason": {"last"}, "target": {a}}, 409)
	post(history, url.Values{"action": {"update"}, "revision": {"4"}, "reason": {"reviewed"}, "status": {"closed"}}, 200)
	if cases, err := db.CurrentInvestigations(ctx, b, 0); err != nil || len(cases) != 0 {
		t.Fatalf("detached target still listed: %+v %v", cases, err)
	}
	f.grant(t, "asset:"+first.Asset.ID, webauth.Admin)
	serveAccess(t, h, f.request("GET", history+"?before=4", nil), 403)
	post(history, comment, 403)
	investigationGrants(t, f, roles)
	serveAccess(t, h, f.request("GET", "/api/v1/findings/"+b+"/cases/"+saved.ID, nil), 403)
	page := serveAccess(t, h, f.request("GET", history+"?before=4", nil), 200)
	var timeline store.InvestigationTimeline
	if err := json.Unmarshal(page.Body.Bytes(), &timeline); err != nil || len(timeline.History) != 3 ||
		timeline.History[0].Action != "decision" || timeline.History[1].Reason != "private-comment" ||
		timeline.History[2].Actor != "web:"+decision.actor || timeline.History[2].DecisionID != decision.id ||
		timeline.History[0].EvidenceRef != "ticket-1" || len(timeline.Members) != 2 {
		t.Fatalf("history=%s err=%v", page.Body, err)
	}
	for _, m := range timeline.Members {
		want := detail(m.FindingID)
		if m.Attached != (m.FindingID == a) || m.AssetID != want.Asset.ID || m.TriageStatus != want.Finding.TriageStatus ||
			m.SourceStatus != want.Finding.SourceStatus || m.Source != want.Finding.Source || m.SourceFindingID != want.Finding.SourceFindingID {
			t.Fatalf("unexpected individual state: %+v", m)
		}
	}
	events, err := db.QueryEvents(ctx, saved.ID)
	if err != nil || len(events) != 5 || events[0].ID != decision.id || events[0].Actor != "web:"+decision.actor ||
		events[3].EventType != "investigation.detach" || events[3].BeforeRef != "3" || events[3].AfterRef != "4" {
		t.Fatalf("case audit=%+v err=%v", events, err)
	}
	for _, private := range []string{"private-", f.proof.subject, f.cookie.Value, "ticket-1"} {
		if strings.Contains(fmt.Sprint(f.events, events), private) {
			t.Fatal("private data in audit")
		}
	}
	if !reflect.DeepEqual(detail(a), first) || !reflect.DeepEqual(detail(b), second) {
		t.Fatal("case writes changed original evidence, status or individual events")
	}
	for _, localPath := range []string{path, history} {
		for method, want := range map[string]int{"GET": 404, "POST": 405} {
			w := httptest.NewRecorder()
			s.Handler().ServeHTTP(w, f.request(method, localPath, comment))
			if w.Code != want || strings.Contains(w.Body.String(), "private-comment") {
				t.Fatalf("ordinary router %s %s: %d want %d", method, localPath, w.Code, want)
			}
		}
	}
}

func TestWebAccessInvestigationRechecksEveryAsset(t *testing.T) {
	s, db := newFindingsAPITestServer(t)
	a := seedConsoleDependabot(t, db, "app", 1, "CVE-2099-0001")
	b, _ := seedConsoleTrivy(t, db)
	one, err := db.GetFindingDetail(t.Context(), a)
	if err != nil {
		t.Fatal(err)
	}
	two, err := db.GetFindingDetail(t.Context(), b)
	if err != nil {
		t.Fatal(err)
	}
	f := newAccessFixture(t, "asset:"+one.Asset.ID, webauth.Analyst)
	c, err := db.RecordInvestigation(t.Context(), store.InvestigationChange{Action: "create", Actor: "operator", Findings: []string{a, b},
		Name: "case", Reason: "investigate", Owner: "team", Due: f.now.Add(time.Hour)}, f.now)
	if err != nil {
		t.Fatal(err)
	}
	path := "/api/v1/findings/" + a + "/cases/" + c.ID
	for _, method := range []string{"GET", "POST"} {
		investigationGrants(t, f, map[string]webauth.Role{one.Asset.ID: webauth.Analyst, two.Asset.ID: webauth.Admin})
		g := f.gate
		calls := 0
		g.lookup = func(key [32]byte) (*webSession, *webauth.Policy) {
			calls++
			if calls == 4 {
				f.grant(t, "asset:"+one.Asset.ID, webauth.Analyst)
			}
			return f.gate.lookup(key)
		}
		var form url.Values
		if method == "POST" {
			form = url.Values{"csrf_token": {f.session.token()}, "action": {"detach"}, "target": {b}, "revision": {"1"}, "reason": {"remove"}}
		}
		serveAccess(t, s.protectedHandler(s.routes(), g), f.request(method, path, form), 403)
	}
	investigationGrants(t, f, map[string]webauth.Role{one.Asset.ID: webauth.Analyst, two.Asset.ID: webauth.Analyst})
	for _, tc := range []struct {
		method        string
		summary       bool
		expireSession bool
	}{
		{"GET", true, false}, {"GET", false, false}, {"POST", false, true}, {"POST", false, false},
	} {
		initial := f.now
		f.session.principal.ExpiresAt = initial.Add(time.Hour)
		if tc.expireSession {
			f.session.principal.ExpiresAt = initial.Add(time.Second)
		}
		g := f.gate
		calls := 0
		g.lookup = func(key [32]byte) (*webSession, *webauth.Policy) {
			calls++
			if (tc.summary && calls == 3) || calls == 4 {
				f.now = f.proof.until
				if tc.expireSession {
					f.now = f.session.principal.ExpiresAt
				}
			}
			return f.gate.lookup(key)
		}
		target := path
		if tc.summary {
			target = strings.TrimSuffix(path, "/"+c.ID)
		}
		form := url.Values{"csrf_token": {f.session.token()}, "action": {"comment"}, "revision": {"1"}, "reason": {"expired"}}
		serveAccess(t, s.protectedHandler(s.routes(), g), f.request(tc.method, target, form), 403)
		f.now = initial
	}
	g := f.gate
	g.audit = func(webDecision) error { return errors.New("audit unavailable") }
	form := url.Values{"csrf_token": {f.session.token()}, "action": {"comment"}, "revision": {"1"}, "reason": {"note"}}
	serveAccess(t, s.protectedHandler(s.routes(), g), f.request("POST", path, form), 503)
	if rows, err := db.InvestigationHistory(t.Context(), c.ID, 0); err != nil || len(rows) != 1 {
		t.Fatalf("denied changes committed: %v %v", rows, err)
	}
}

func TestWebAccessInvestigationReopensOnlyOnConfirmedRecurrence(t *testing.T) {
	s, db := newFindingsAPITestServer(t)
	ctx := t.Context()
	f := newAccessFixture(t, "console", webauth.Admin)
	alert := model.Alert{Owner: "example", Repo: "service", Number: 1, State: "open", CVEID: "CVE-2099-0001", Severity: model.SeverityHigh}
	observe := func(state string) {
		t.Helper()
		f.now = f.now.Add(time.Second)
		run, err := db.StartIngestRun(ctx, "dependabot", "example/service", f.now)
		if err != nil {
			t.Fatal(err)
		}
		alert.State = state
		if err := db.ObserveDependabot(ctx, alert, run.ID, f.now); err != nil {
			t.Fatal(err)
		}
	}
	observe("open")
	findings, err := db.QueryFindings(ctx)
	if err != nil || len(findings) != 1 {
		t.Fatalf("seed=%v err=%v", findings, err)
	}
	id := findings[0].ID
	f.grant(t, "asset:"+findings[0].AssetID, webauth.Analyst)
	c, err := db.RecordInvestigation(ctx, store.InvestigationChange{Action: "create", Actor: "operator", Findings: []string{id},
		Name: "case", Owner: "team", Reason: "review", Due: f.now.Add(time.Hour)}, f.now)
	if err != nil {
		t.Fatal(err)
	}
	h := s.protectedHandler(s.routes(), f.gate)
	path := "/api/v1/findings/" + id + "/cases/" + c.ID
	post := func(form url.Values, want int) {
		t.Helper()
		form.Set("csrf_token", f.session.token())
		serveAccess(t, h, f.request("POST", path, form), want)
	}
	observe("fixed")
	post(url.Values{"action": {"update"}, "revision": {"1"}, "reason": {"review complete"}, "status": {"closed"}}, 200)
	observe("open")
	observe("open")
	before, err := db.GetFindingDetail(ctx, id)
	if err != nil || len(before.Observations) != 4 {
		t.Fatalf("observations=%v err=%v", before.Observations, err)
	}
	if current, err := db.CurrentInvestigations(ctx, id, 0); err != nil || len(current) != 1 || current[0].Status != "closed" {
		t.Fatalf("source observation reopened case: %v %v", current, err)
	}
	reopen := url.Values{"action": {"reopen"}, "target": {id}, "revision": {"2"}, "reason": {"confirmed recurrence"}}
	for _, i := range []int{0, 1, 3, 2} {
		reopen.Set("evidence_ref", before.Observations[i].ID)
		if i == 2 {
			post(reopen, 200)
		} else {
			post(reopen, 409)
		}
	}
	after, err := db.GetFindingDetail(ctx, id)
	if err != nil || !reflect.DeepEqual(before, after) {
		t.Fatalf("reopen changed source or triage: %v", err)
	}
	rows, err := db.InvestigationHistory(ctx, c.ID, 0)
	if err != nil || len(rows) != 3 || rows[0].Status != "in_progress" || rows[0].Target != id || !rows[0].Due.Equal(c.Due) || rows[1].Status != "closed" {
		t.Fatalf("timeline=%v err=%v", rows, err)
	}
	post(url.Values{"action": {"update"}, "revision": {"3"}, "reason": {"closed again"}, "status": {"closed"}}, 200)
	reopen.Set("revision", "4")
	post(reopen, 409)
}
