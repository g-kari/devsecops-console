package web

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/model"
	"github.com/g-kari/dependabot-alert-notice/internal/store"
	"github.com/g-kari/dependabot-alert-notice/internal/webauth"
)

const (
	privateList  = "/findings/saved/private"
	privateWrite = "/settings/finding-searches"
)

func privateFixture(t *testing.T, s *Server, db *store.PrivateSearchDB, subject string) (*accessFixture, http.Handler) {
	t.Helper()
	f := newAccessFixture(t, "console", webauth.Analyst)
	f.proof.subject, f.session.principal.Subject = subject, subject
	f.grant(t, "console", webauth.Analyst)
	f.gate.searches = db
	return f, s.protectedHandler(s.routes(), f.gate)
}

func searchDB(t *testing.T) *store.PrivateSearchDB {
	t.Helper()
	db, err := store.NewPrivateSearchDB()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Error(err)
		}
	})
	return db
}

func privateForm(name, conditions string) url.Values {
	return url.Values{"action": {"create"}, "name": {name}, "version": {"v1"}, "conditions": {conditions}, "revision": {"0"}}
}

func privatePost(t *testing.T, h http.Handler, f *accessFixture, v url.Values, want int) store.PrivateSearch {
	t.Helper()
	v.Set("csrf_token", f.session.token())
	w := serveAccess(t, h, f.request("POST", privateWrite, v), want)
	var item store.PrivateSearch
	if want == 200 {
		if err := json.Unmarshal(w.Body.Bytes(), &item); err != nil || item.ID == "" {
			t.Fatalf("private change receipt: %v", err)
		}
	}
	return item
}

func privateRun(t *testing.T, h http.Handler, f *accessFixture, item store.PrivateSearch, offset int, want int) string {
	t.Helper()
	req := f.request("GET", privateList+"/results", nil)
	req.Header.Set(savedSearchHeader, url.Values{"id": {item.ID}, "revision": {strconv.FormatInt(item.Revision, 10)}, "offset": {strconv.Itoa(offset)}}.Encode())
	return serveAccess(t, h, req, want).Body.String()
}

func TestPrivateSearchContextIsSessionBoundAndIndependentOfCSRF(t *testing.T) {
	s, _ := newFindingsAPITestServer(t)
	db := searchDB(t)
	f, h := privateFixture(t, s, db, "first")
	const header = "X-Finding-Context"
	read := func(h http.Handler, f *accessFixture) (string, string) {
		t.Helper()
		w := serveAccess(t, h, f.request("GET", privateList, nil), 200)
		var body struct {
			Token string `json:"csrf_token"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		tag := w.Header().Get(header)
		if len(tag) != 64 || tag == body.Token || tag == webDigest(f.cookie.Value) ||
			tag == webDigest(f.proof.issuer+"\x00"+f.proof.subject) || strings.Contains(w.Body.String(), tag) {
			t.Fatal("missing or identifying search context")
		}
		return tag, body.Token
	}
	first, token := read(h, f)
	if tag, otherToken := read(h, f); first != tag || token == "" || token != otherToken {
		t.Fatal("two tabs did not share the initial session and token")
	}
	form := privateForm("初動確認", "severity=low")
	form.Set("csrf_token", token)
	serveAccess(t, h, f.request("POST", privateWrite, form), 200)
	replay := f.request("POST", privateWrite, form)
	replay.Header.Set(header, first)
	if w := serveAccess(t, h, replay, 403); w.Header().Get(header) != "" {
		t.Fatal("denied POST asserted continuity")
	}
	if tag, fresh := read(h, f); tag != first || fresh == token || fresh == "" {
		t.Fatal("a consumed CSRF changed the session context or remained usable")
	}
	req := f.request("GET", "/findings/saved/results", nil)
	req.Header.Set(savedSearchHeader, "severity=low")
	if w := serveAccess(t, h, req, 200); w.Header().Get(header) != first {
		t.Fatal("temporary result not bound to catalog session")
	}
	for _, subject := range []string{"first", "second"} {
		other, handler := privateFixture(t, s, db, subject)
		if tag, _ := read(handler, other); tag == first {
			t.Fatal("another session inherited a temporary search context")
		}
	}
	otherGate := f.gate
	otherGate.client = "new-client"
	f.proof.client = otherGate.client
	if tag, _ := read(s.protectedHandler(s.routes(), otherGate), f); tag == first {
		t.Fatal("foreign client inherited context")
	}
	f.proof.client = f.gate.client
	f.session = &webSession{principal: f.session.principal}
	if tag, _ := read(h, f); tag == first {
		t.Fatal("replacement session inherited context")
	}
	f.session.principal.Revoked = true
	if w := serveAccess(t, h, f.request("GET", privateList, nil), 401); w.Header().Get(header) != "" {
		t.Fatal("expired session returned context")
	}
	if w := findingsAPIRequest(t, s, "GET", "/findings/saved", 200); w.Header().Get(header) != "" {
		t.Fatal("local handler returned context")
	}
}

func TestPrivateSearchOwnerScopeAndRevisions(t *testing.T) {
	s, db := newFindingsAPITestServer(t)
	catalog := searchDB(t)
	f, h := privateFixture(t, s, catalog, "first")
	other, otherHandler := privateFixture(t, s, catalog, "second")
	other.grant(t, "console", webauth.Admin)
	seedAPIFinding(t, db, "alpha", 1, model.SeverityHigh, "open")
	v := privateForm("初動確認", "severity=high&limit=1")
	original := privatePost(t, h, f, v, 200)
	if original.Revision != 1 {
		t.Fatal("expected first revision")
	}
	serveAccess(t, h, f.request("POST", privateWrite, v), 403)
	privatePost(t, h, f, v, 409)
	if strings.Contains(serveAccess(t, otherHandler, other.request("GET", privateList, nil), 200).Body.String(), original.ID) {
		t.Fatal("other admin saw search")
	}
	privateRun(t, otherHandler, other, original, 0, 404)
	theirs := privatePost(t, otherHandler, other, v, 200)
	if theirs.ID == original.ID {
		t.Fatal("owners share search")
	}
	fresh, freshHandler := privateFixture(t, s, catalog, "first")
	if !strings.Contains(serveAccess(t, freshHandler, fresh.request("GET", privateList, nil), 200).Body.String(), original.ID) {
		t.Fatal("same user could not reopen")
	}
	for _, pair := range [][2]string{{"検索結果 1件", "alpha"}, {"検索結果 2件", "beta"}} {
		body := privateRun(t, h, f, original, 0, 200)
		if !strings.Contains(body, pair[0]) || !strings.Contains(body, "example/"+pair[1]) || !strings.Contains(body, "不明（証拠なし）") || !strings.Contains(body, f.now.Format(time.RFC3339)) {
			t.Fatalf("wrong snapshot for %v", pair)
		}
		if pair[1] == "alpha" {
			seedAPIFinding(t, db, "beta", 2, model.SeverityHigh, "open")
		}
	}
	s.cfg.Targets[0].Excludes = []string{"beta"}
	body := privateRun(t, h, f, original, 0, 200)
	if !strings.Contains(body, "検索結果 1件") || strings.Contains(body, "example/beta") {
		t.Fatal("stale monitoring scope")
	}
	v.Set("action", "update")
	v.Set("revision", "1")
	v.Set("id", original.ID)
	v.Set("conditions", "severity=low")
	privatePost(t, otherHandler, other, v, 409)
	next := privatePost(t, h, f, v, 200)
	privatePost(t, h, f, v, 409)
	privateRun(t, h, f, original, 0, 409)
	if next.Revision != 2 || !strings.Contains(privateRun(t, h, f, next, 0, 200), "検索結果 0件") {
		t.Fatal("stale revision")
	}
	del := url.Values{"action": {"delete"}, "id": {next.ID}, "revision": {"1"}}
	privatePost(t, h, f, del, 409)
	del.Set("revision", "2")
	privatePost(t, otherHandler, other, del, 409)
	f.grant(t, "console", webauth.Viewer)
	privatePost(t, h, f, del, 403)
	privateRun(t, h, f, next, 0, 200)
	f.grant(t, "asset:one", webauth.Admin)
	privateRun(t, h, f, next, 0, 403)
	serveAccess(t, h, f.request("GET", privateList, nil), 403)
	f.grant(t, "console", webauth.Analyst)
	privatePost(t, h, f, del, 200)
	privateRun(t, h, f, next, 0, 404)
	privateRun(t, otherHandler, other, theirs, 0, 200)
	if again := privatePost(t, h, f, privateForm("初動確認", "severity=high"), 200); again.ID == next.ID {
		t.Fatal("deleted ID reused")
	}
	privatePost(t, h, f, del, 409)
}

func TestPrivateSearchClosedSchemaAndGate(t *testing.T) {
	s, _ := newFindingsAPITestServer(t)
	f, h := privateFixture(t, s, searchDB(t), "synthetic")
	without := f.gate
	without.searches = nil
	for _, handler := range []http.Handler{s.Handler(), s.protectedHandler(s.routes(), without)} {
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, f.request("GET", "/findings/saved", nil))
		if w.Code != 200 || strings.Contains(w.Body.String(), "自分の検索") {
			t.Fatal("private UI installed without synthetic database")
		}
		for _, req := range []*http.Request{f.request("GET", privateList, nil), f.request("GET", privateList+"/results", nil), f.request("POST", privateWrite, nil)} {
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, req)
			if w.Code < 400 {
				t.Fatal("private route enabled outside fixture")
			}
		}
	}
	if !strings.Contains(serveAccess(t, h, f.request("GET", "/findings/saved", nil), 200).Body.String(), "自分の検索") {
		t.Fatal("protected UI missing")
	}
	for _, raw := range []string{"", "limit=50&view=list", "severity=", "severity=high&severity=low", "offset=0&severity=low", "unknown=1", "task=retired", "priority=old", "owner=secret", "q=raw", "asset_id=raw", "source=private", "environment=raw", "cve=raw", "as_of=2026", "severity=high&environment=token%3Aexample"} {
		t.Run(raw, func(t *testing.T) { privatePost(t, h, f, privateForm("初動確認", raw), 400) })
	}
	for k, val := range map[string]string{"name": "raw", "version": "v0", "revision": "01", "owner": "second", "id": "forged", "role": "admin"} {
		v := privateForm("初動確認", "severity=high")
		v.Set(k, val)
		privatePost(t, h, f, v, 400)
	}
	v := privateForm("初動確認", "severity=high")
	v["conditions"] = append(v["conditions"], "source=trivy")
	privatePost(t, h, f, v, 400)
	serveAccess(t, h, f.request("GET", privateList+"?q=raw", nil), 400)
	serveAccess(t, h, f.request("POST", privateWrite, nil), 403)
	if strings.Contains(serveAccess(t, h, f.request("GET", privateList, nil), 200).Body.String(), "初動確認") {
		t.Fatal("invalid filters saved")
	}
}

func TestPrivateSearchRecalculatesAssignmentPriorityAndFreshnessBeforePagination(t *testing.T) {
	s, db := newFindingsAPITestServer(t)
	f, h := privateFixture(t, s, searchDB(t), "analyst")
	seedAPIFinding(t, db, "early", 1, model.SeverityLow, "open")
	id := previewFindingID(t, db)
	seedAPIFinding(t, db, "later", 2, model.SeverityLow, "open")
	unsupported := seedConsoleDependabot(t, db, "unsupported", 3, "GHSA-xxxx-yyyy-zzzz")
	c, err := db.RecordInvestigation(t.Context(), store.InvestigationChange{Action: "create", Name: "private-case", Owner: "private-team", Actor: "private-actor", Reason: "private-note", Due: f.now.Add(time.Hour), Findings: []string{id, unsupported}}, f.now)
	if err != nil {
		t.Fatal(err)
	}
	importAPIEnrichment(t, db, "kev", `{"catalogVersion":"synthetic.1","dateReleased":"2026-11-05T00:00:00Z","count":1,"vulnerabilities":[{"cveID":"CVE-2026-0001","dateAdded":"2026-11-04"}]}`, f.now.Add(-96*time.Hour), 211)
	importAPIEnrichment(t, db, "epss", "#model_version:synthetic,score_date:2026-12-01\ncve,epss,percentile\nCVE-2026-0001,0,0\n", f.now, 212)
	preview := readPreviewResponse(t, s, id, f.now)
	if preview.Result.ScoreResult == nil {
		t.Fatal("missing preview")
	}
	priority := preview.Result.ScoreResult.Priority
	before := nativeSnapshot(t, db)
	item := privatePost(t, h, f, privateForm("担当確認", "source=dependabot&view=owner&assignment=assigned&priority="+priority+"&limit=1"), 200)
	body := privateRun(t, h, f, item, 0, 200)
	for _, want := range []string{"検索結果 1件", "1–1 件目", id, riskPriorityLabel(priority), "担当グループ 1", "掲載あり（Stale / 時点外）", "0%（Fresh）"} {
		if !strings.Contains(body, want) {
			t.Errorf("missing %q in private result", want)
		}
	}
	for _, omit := range []string{unsupported, "private-team", "private-note", "example/later", "?list=", "?q=", "priority=", "assignment="} {
		if strings.Contains(body, omit) {
			t.Errorf("exposed %q", omit)
		}
	}
	other := privatePost(t, h, f, privateForm("再検査", "assignment=assigned&priority=unavailable"), 200)
	if body := privateRun(t, h, f, other, 0, 200); !strings.Contains(body, unsupported) || !strings.Contains(body, "検索結果 1件") {
		t.Fatal("unsupported preview assigned a priority")
	}
	noOwner := privatePost(t, h, f, privateForm("調査中", "assignment=unassigned&limit=1"), 200)
	if body := privateRun(t, h, f, noOwner, 0, 200); !strings.Contains(body, "example/later") || !strings.Contains(body, "検索結果 1件") {
		t.Fatal("unassigned match")
	}
	if nativeSnapshot(t, db) != before {
		t.Fatal("private search changed application data")
	}
	_, err = db.RecordInvestigation(t.Context(), store.InvestigationChange{Action: "update", ID: c.ID, Revision: 1, Status: "closed", Actor: "private-actor", Reason: "private-note"}, f.now)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(privateRun(t, h, f, item, 0, 200), "検索結果 0件") || !strings.Contains(privateRun(t, h, f, noOwner, 1, 200), "2–2 件目") {
		t.Fatal("stale assignment after closure")
	}
}

func TestPrivateSearchRetiredConditionsNeverRunOrLeak(t *testing.T) {
	s, _ := newFindingsAPITestServer(t)
	db := searchDB(t)
	f, h := privateFixture(t, s, db, "synthetic")
	owner := webDigest(webDigest(f.proof.issuer+"\x00"+f.proof.subject) + "\x00" + f.proof.client)
	for i, item := range []store.PrivateSearch{
		{Name: "初動確認", Version: "v0", Conditions: "limit=50&severity=high"},
		{Name: "調査中", Version: "v1", Conditions: "retired=raw"},
		{Name: "担当確認", Version: "v1", Conditions: ""},
		{Name: "raw-name", Version: "v1", Conditions: "limit=50&severity=low"},
	} {
		old, err := db.Change(t.Context(), owner, strconv.Itoa(i), "create", item, func() (time.Time, error) { return f.now, nil })
		if err != nil {
			t.Fatal(err)
		}
		body := serveAccess(t, h, f.request("GET", privateList, nil), 200).Body.String()
		if !strings.Contains(body, old.ID) || strings.Contains(body, "raw") || strings.Contains(body, "conditions") || strings.Contains(body, item.Name) {
			t.Fatal("retired conditions exposed")
		}
		privateRun(t, h, f, old, 0, 409)
		privatePost(t, h, f, url.Values{"action": {"delete"}, "id": {old.ID}, "revision": {"1"}}, 200)
	}
}

func TestPrivateSearchRechecksAuthorityAndAudit(t *testing.T) {
	s, _ := newFindingsAPITestServer(t)
	db := searchDB(t)
	f, h := privateFixture(t, s, db, "first")
	item := privatePost(t, h, f, privateForm("調査中", "severity=high"), 200)
	for _, test := range []struct{ method, path string }{
		{"GET", privateList}, {"GET", privateList + "/results"}, {"POST", privateWrite},
	} {
		gate := f.gate
		calls := 0
		gate.lookup = func(key [32]byte) (*webSession, *webauth.Policy) {
			calls++
			if calls == 3 {
				return nil, nil
			}
			return f.gate.lookup(key)
		}
		req := f.request(test.method, test.path, url.Values{"action": {"delete"}, "revision": {"1"}, "id": {item.ID}, "csrf_token": {f.session.token()}})
		req.Header.Set(savedSearchHeader, "id="+item.ID+"&revision=1")
		serveAccess(t, s.protectedHandler(s.routes(), gate), req, 403)
		if calls != 3 {
			t.Fatal("missing final authority check")
		}
	}
	gate := f.gate
	gate.audit = func(webDecision) error { return errors.New("audit offline") }
	privatePost(t, s.protectedHandler(s.routes(), gate), f, privateForm("初動確認", "source=trivy"), 503)
	privateRun(t, h, f, item, 0, 200)
	if strings.Contains(serveAccess(t, h, f.request("GET", privateList, nil), 200).Body.String(), "初動確認") {
		t.Fatal("audit failure allowed write")
	}
	// Same issuer and subject in another verified client must not share a catalog.
	f.proof.client = "other-client"
	gate = f.gate
	gate.client = f.proof.client
	privateRun(t, s.protectedHandler(s.routes(), gate), f, item, 0, 404)
}
