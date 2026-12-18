package web

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/findingtriage"
	"github.com/g-kari/dependabot-alert-notice/internal/model"
	"github.com/g-kari/dependabot-alert-notice/internal/webauth"
)

const testOrigin = "https://console.invalid"

// Only this fixture supplies verified ingress and a session. There is no
// HTTP endpoint that accepts an identity, role, scope or session snapshot.
type accessFixture struct {
	gate    webGate
	proof   verifiedAccess
	cookie  *http.Cookie
	session *webSession
	policy  *webauth.Policy
	now     time.Time
	mu      sync.Mutex
	events  []webDecision
}

func newAccessFixture(t *testing.T, scope string, role webauth.Role) *accessFixture {
	t.Helper()
	f := &accessFixture{now: time.Date(2026, 12, 1, 1, 2, 3, 0, time.UTC)}
	f.cookie = newWebSessionCookie()
	f.proof = verifiedAccess{
		issuer: "https://id.invalid", subject: "synthetic-actor", client: "console-test",
		session: sha256.Sum256([]byte(f.cookie.Value)), from: f.now, until: f.now.Add(time.Minute),
	}
	f.session = &webSession{principal: webauth.SessionSnapshot{
		Provider: webauth.Provider, Issuer: f.proof.issuer, Subject: f.proof.subject,
		AuthenticatedAt: f.now, ExpiresAt: f.now.Add(time.Hour),
	}}
	f.grant(t, scope, role)
	key := f.proof.session
	f.gate = webGate{
		host: "console.invalid", client: "console-test", now: func() time.Time { return f.now },
		lookup: func(digest [32]byte) (*webSession, *webauth.Policy) {
			if digest != key {
				return nil, nil
			}
			return f.session, f.policy
		},
		audit: func(e webDecision) error {
			f.mu.Lock()
			defer f.mu.Unlock()
			f.events = append(f.events, e)
			return nil
		},
	}
	return f
}

func (f *accessFixture) grant(t *testing.T, scope string, role webauth.Role) {
	t.Helper()
	p, err := webauth.NewPolicy(f.proof.issuer, []webauth.Grant{{Subject: f.proof.subject, Scope: scope, Role: role}})
	if err != nil {
		t.Fatal(err)
	}
	f.policy = p
}

func (f *accessFixture) request(method, path string, form url.Values) *http.Request {
	r := httptest.NewRequest(method, testOrigin+path, strings.NewReader(form.Encode()))
	r.Header.Set("Origin", testOrigin)
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.AddCookie(f.cookie)
	return r.WithContext(context.WithValue(r.Context(), verifiedAccessKey{}, f.proof))
}

func serveAccess(t *testing.T, h http.Handler, r *http.Request, want int) *httptest.ResponseRecorder {
	t.Helper()
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != want {
		t.Fatalf("%s %s returned %d, want %d", r.Method, r.URL.Path, w.Code, want)
	}
	if want >= 400 && (w.Body.String() != http.StatusText(want)+"\n" || w.Header().Get("Cache-Control") != "no-store") {
		t.Fatalf("unexpected denial response for %s: %d", r.URL.Path, w.Code)
	}
	return w
}

func TestWebAccessNeedsBothTrustedIngressAndCurrentSession(t *testing.T) {
	s, _, _ := newTestServer(t)
	f := newAccessFixture(t, "console", webauth.Viewer)
	c := f.cookie
	if c.Valid() != nil || !strings.HasPrefix(c.Name, "__Host-") || c.Path != "/" || c.Domain != "" ||
		!c.Secure || !c.HttpOnly || c.SameSite != http.SameSiteStrictMode || c.Value == newWebSessionCookie().Value {
		t.Fatal("session cookie must be unique, host-only, Secure, HttpOnly and Strict")
	}
	h := s.protectedHandler(s.routes(), f.gate)
	for _, tc := range []struct {
		name   string
		change func(*http.Request)
	}{
		{"direct", func(r *http.Request) { *r = *r.WithContext(context.Background()) }},
		{"no cookie", func(r *http.Request) { r.Header.Del("Cookie") }},
		{"duplicate cookie", func(r *http.Request) { r.AddCookie(f.cookie) }},
		{"foreign cookie", func(r *http.Request) { r.Header.Set("Cookie", webSessionCookie+"="+rand.Text()) }},
		{"http", func(r *http.Request) { r.TLS = nil }},
		{"foreign host", func(r *http.Request) { r.Host = "other.invalid" }},
		{"canceled", func(r *http.Request) {
			ctx, cancel := context.WithCancel(r.Context())
			cancel()
			*r = *r.WithContext(ctx)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := f.request("GET", "/api/v1/openapi.json", nil)
			r.RemoteAddr = "127.0.0.1:8910"
			r.Header.Set("X-Forwarded-User", f.proof.subject)
			r.Header.Set("X-Forwarded-Proto", "https")
			r.Header.Set("Cf-Access-Authenticated-User-Email", "admin@example.invalid")
			r.Header.Set("Cf-Access-Jwt-Assertion", "unverified")
			r.Header.Set("Authorization", "Bearer unverified")
			tc.change(r)
			serveAccess(t, h, r, 401)
		})
	}
	for _, tc := range []struct {
		name   string
		change func(*accessFixture)
	}{
		{"wrong issuer", func(f *accessFixture) { f.proof.issuer += "other" }},
		{"wrong client", func(f *accessFixture) { f.proof.client += "other" }},
		{"wrong subject", func(f *accessFixture) { f.proof.subject += "other" }},
		{"wrong generation", func(f *accessFixture) { f.proof.session[0] ^= 1 }},
		{"unknown session", func(f *accessFixture) {
			f.cookie.Value = rand.Text()
			f.proof.session = sha256.Sum256([]byte(f.cookie.Value))
		}},
		{"future proof", func(f *accessFixture) { f.proof.from = f.now.Add(time.Second) }},
		{"expired proof", func(f *accessFixture) { f.now = f.proof.until }},
		{"foreign provider", func(f *accessFixture) { f.session.principal.Provider = "github" }},
		{"future session", func(f *accessFixture) { f.session.principal.AuthenticatedAt = f.now.Add(time.Second) }},
		{"expired session", func(f *accessFixture) { f.session.principal.ExpiresAt = f.now }},
		{"revoked", func(f *accessFixture) { f.session.principal.Revoked = true }},
		{"logged out", func(f *accessFixture) { f.session = nil }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newAccessFixture(t, "console", webauth.Viewer)
			h := s.protectedHandler(s.routes(), f.gate)
			serveAccess(t, h, f.request("GET", "/api/v1/openapi.json", nil), 200)
			tc.change(f)
			serveAccess(t, h, f.request("GET", "/api/v1/openapi.json", nil), 401)
		})
	}
}

func TestWebAccessDefaultDenyAndLocalCompatibility(t *testing.T) {
	s, _, m := newTestServer(t)
	s.cfg.Web.Host = "127.0.0.1"
	s = New(s.cfg, "", s.store, m)
	if s.address != "127.0.0.1:0" {
		t.Fatalf("loopback address = %s", s.address)
	}
	local := httptest.NewRequest("GET", "http://127.0.0.1/api/v1/openapi.json", nil)
	local.RemoteAddr = "127.0.0.1:1234"
	serveAccess(t, s.Handler(), local, 200)
	f := newAccessFixture(t, "console", webauth.Admin)
	h := s.protectedHandler(s.routes(), f.gate)
	serveAccess(t, h, local, 401)
	serveAccess(t, s.protectedHandler(s.routes(), webGate{}), f.request("GET", "/", nil), 503)
	saveAlert(s.store, 1, "synthetic", model.SeverityHigh)
	for _, op := range []string{
		"POST /alerts/1/approve", "POST /alerts/1/reject", "POST /alerts/1/merge",
		"GET /api/logs-stream", "GET /api/connectivity-stream", "GET /logs",
		"POST /api/connectivity-test", "GET /settings", "POST /settings", "POST /settings/codex/login",
		"POST /settings/targets/add", "POST /api/poll", "POST /api/evaluate/1",
		"POST /reports/vulnerabilities/refresh", "GET /api/tui/credentials", "PATCH /api/tui/credentials",
		"PUT /api/tui/config", "POST /api/tui/poll", "POST /api/tui/enrichment-refresh/operations",
		"GET /api/tui/enrichment-refresh/operations/one", "POST /api/v1/findings/one/triage",
		"GET /unknown", "GET /api/v1/unregistered", "GET /settings/../", "GET /%73ettings",
		"DELETE /api/v1/findings", "HEAD /settings", "OPTIONS /api/v1/openapi.json",
	} {
		method, path, _ := strings.Cut(op, " ")
		r := f.request(method, path, url.Values{"csrf_token": {f.session.token()}})
		r.Header.Set("X-Role", "admin")
		serveAccess(t, h, r, 403)
	}
	if f.events[1].route != "POST /alerts/{id}/approve" || f.events[1].result != "forbidden" {
		t.Fatal("blocked approval missing from route audit")
	}
	if len(m.approved)+len(m.rejected) != 0 {
		t.Fatal("approval handler executed")
	}
}

func TestWebAccessUsesPersistedAssetAndLocalRoles(t *testing.T) {
	s, db := newFindingsAPITestServer(t)
	id := seedConsoleDependabot(t, db, "alpha", 1, "CVE-2099-0001")
	other := seedConsoleDependabot(t, db, "beta", 2, "CVE-2099-0002")
	detail, err := db.GetFindingDetail(t.Context(), id)
	if err != nil {
		t.Fatal(err)
	}
	scope := "asset:" + detail.Asset.ID
	path := "/api/v1/findings/" + id
	mux := s.routes()
	// Exercise the detached planner only. No write endpoint is registered
	// by Server.Handler, and this synthetic route never commits a decision.
	calls := 0
	mux.HandleFunc("POST /api/v1/findings/{id}/triage", func(w http.ResponseWriter, r *http.Request) {
		calls++
		auth := r.Context().Value(webRequestKey{}).(webRequest)
		decision, err := findingtriage.Plan(findingtriage.Input{
			Current:   findingtriage.Snapshot{FindingID: id, Scope: scope, Status: model.TriageStatusNew},
			Command:   findingtriage.Command{ID: "one", FindingID: r.PathValue("id"), To: model.TriageStatusTriaged, Reason: "reviewed"},
			Principal: auth.session.principal, Policy: auth.policy, Now: auth.at,
			Prior: findingtriage.ReceiptLookup{Complete: true},
		})
		if err != nil || decision.Change == nil || decision.Change.Audit.Actor != "synthetic-actor" {
			t.Fatalf("unexpected triage plan: %v", err)
		}
		w.WriteHeader(http.StatusNoContent)
	})
	f := newAccessFixture(t, scope, webauth.Viewer)
	h := s.protectedHandler(mux, f.gate)
	serveAccess(t, h, f.request("GET", path, nil), 200)
	serveAccess(t, h, f.request("GET", "/api/v1/findings/"+other, nil), 403)
	serveAccess(t, h, f.request("GET", "/api/v1/findings?asset_id="+detail.Asset.ID, nil), 403)
	for _, role := range []webauth.Role{webauth.Viewer, webauth.Analyst, webauth.Admin} {
		f.grant(t, scope, role)
		form := url.Values{"csrf_token": {f.session.token()}, "scope": {scope}, "role": {"admin"}, "actor": {"forged"}}
		serveAccess(t, h, f.request("POST", "/api/v1/findings/"+other+"/triage", form), 403)
		r := f.request("POST", path+"/triage", form)
		r.Header.Set("X-Role", "admin")
		r.Header.Set("X-Forwarded-User", "forged")
		want := 204
		if role == webauth.Viewer {
			want = 403
		}
		serveAccess(t, h, r, want)
		serveAccess(t, h, f.request("POST", path+"/triage", form), 403)
	}
	if calls != 2 {
		t.Fatalf("planner calls=%d, want 2", calls)
	}
	f.grant(t, scope, webauth.Analyst)
	editor := "/settings/finding-context/" + id
	page := serveAccess(t, h, f.request("GET", editor, nil), 200)
	token := f.session.token()
	if !strings.Contains(page.Body.String(), token) || page.Header().Get("Set-Cookie") != "" {
		t.Fatal("editor must use server session token")
	}
	form := url.Values{"csrf_token": {token}, "operation": {"save"}, "environment": {"test"}, "revision": {"0"}}
	f.grant(t, scope, webauth.Viewer)
	serveAccess(t, h, f.request("POST", editor, form), 403)
	f.grant(t, scope, webauth.Analyst)
	before, err := db.QueryEvents(t.Context(), id)
	if err != nil {
		t.Fatal(err)
	}
	// Lose access after dispatch while the transaction is in progress.
	g := f.gate
	reads := 0
	g.lookup = func(key [32]byte) (*webSession, *webauth.Policy) {
		reads++
		if reads == 3 {
			return nil, nil
		}
		return f.gate.lookup(key)
	}
	serveAccess(t, s.protectedHandler(s.routes(), g), f.request("POST", editor, form), 403)
	form.Set("csrf_token", f.session.token())
	serveAccess(t, h, f.request("POST", editor, form), 303)
	decision := f.events[len(f.events)-1]
	serveAccess(t, h, f.request("POST", editor, form), 403)
	rows, err := db.FindingContexts(t.Context(), []string{id})
	if err != nil || len(rows[id]) != 1 {
		t.Fatalf("saved contexts=%d, want 1: %v", len(rows[id]), err)
	}
	after, err := db.QueryEvents(t.Context(), id)
	if err != nil || len(after) != len(before)+1 {
		t.Fatalf("want one committed event: %v", err)
	}
	event := after[len(before)]
	if event.ID != decision.id || event.Actor != "web:"+decision.actor || event.AfterRef != strconv.FormatInt(rows[id][0].Revision, 10) {
		t.Fatalf("receipt does not match decision and saved revision: %+v", event)
	}
}

func TestWebAccessAdminCSRFAndDecisionAudit(t *testing.T) {
	s, _, _ := newTestServer(t)
	f := newAccessFixture(t, "console", webauth.Viewer)
	h := s.protectedHandler(s.routes(), f.gate)
	const path = "/settings/appearance"
	token := f.session.token()
	form := url.Values{"csrf_token": {token}, "theme": {"dark"}}
	for _, role := range []webauth.Role{webauth.Viewer, webauth.Analyst} {
		f.grant(t, "console", role)
		serveAccess(t, h, f.request("POST", path, form), 403)
		serveAccess(t, h, f.request("POST", "/settings/repositories/exclude", form), 403)
		serveAccess(t, h, f.request("POST", "/alerts/1/approve", form), 403)
	}
	f.grant(t, "console", webauth.Admin)
	for _, mutate := range []func(*http.Request){
		func(r *http.Request) { r.Header.Del("Origin") },
		func(r *http.Request) { r.Header.Set("Origin", "https://other.invalid") },
		func(r *http.Request) { r.Header.Add("Origin", testOrigin) },
		func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "cross-site") },
		func(r *http.Request) { r.Header.Set("Content-Type", "text/plain") },
	} {
		r := f.request("POST", path, form)
		mutate(r)
		serveAccess(t, h, r, 403)
	}
	other := newAccessFixture(t, "console", webauth.Admin)
	for _, values := range [][]string{nil, {"forged"}, {other.session.token()}, {token, token}, {strings.Repeat("z", 17000)}} {
		r := f.request("POST", path, url.Values{"csrf_token": values, "theme": {"light"}})
		r.AddCookie(&http.Cookie{Name: "csrf_token", Value: "forged"})
		serveAccess(t, h, r, 403)
	}
	serveAccess(t, h, f.request("POST", path+"?csrf_token="+token, form), 403)
	serveAccess(t, h, f.request("HEAD", "/api/v1/openapi.json", nil), 200)
	serveAccess(t, h, f.request("POST", path, form), 303)
	serveAccess(t, h, f.request("POST", path, form), 403)
	last := f.events[len(f.events)-2]
	if last.result != "cookie_prepared" || last.operation != webauth.ManageOperations || last.route != "POST /settings/appearance" || last.actor == "" || last.at != f.now || f.events[len(f.events)-1].result != "csrf_denied" {
		t.Fatalf("missing access decision: %+v", last)
	}
	for _, value := range []string{token, f.cookie.Value, f.proof.subject, "forged", "dark"} {
		if strings.Contains(fmt.Sprint(f.events), value) {
			t.Fatal("raw request or identity data in audit")
		}
	}
	f.gate.audit = func(webDecision) error { return errors.New("private cause") }
	h = s.protectedHandler(s.routes(), f.gate)
	form.Set("csrf_token", f.session.token())
	w := serveAccess(t, h, f.request("POST", path, form), 503)
	if w.Header().Get("Set-Cookie") != "" {
		t.Fatal("write ran without audit")
	}
}

func TestWebAccessRechecksBeforeLocalSettingsChange(t *testing.T) {
	s, _ := newFindingsAPITestServer(t)
	f := newAccessFixture(t, "console", webauth.Viewer)
	const path = "/settings/repositories/exclude"
	post := func() *http.Request {
		return f.request("POST", path, url.Values{"csrf_token": {f.session.token()}, "revision": {"0"}, "owner": {"example"}, "repo": {"alpha"}})
	}
	h := s.protectedHandler(s.routes(), f.gate)
	serveAccess(t, h, f.request("GET", "/api/v1/findings", nil), 200)
	serveAccess(t, h, f.request("GET", connectorStatusTestURL, nil), 403)
	serveAccess(t, h, post(), 403)
	f.grant(t, "console", webauth.Admin)
	serveAccess(t, h, f.request("GET", connectorStatusTestURL, nil), 200)
	withoutRevision := url.Values{"csrf_token": {f.session.token()}, "owner": {"example"}, "repo": {"alpha"}}
	serveAccess(t, h, f.request("POST", path, withoutRevision), 403)
	serveAccess(t, h, f.request("POST", path+"?revision=0", withoutRevision), 403)
	g := f.gate
	g.audit = func(e webDecision) error {
		if e.result == "allow" {
			f.grant(t, "console", webauth.Viewer)
		}
		return f.gate.audit(e)
	}
	serveAccess(t, s.protectedHandler(s.routes(), g), post(), 403)
	allowed, changed := f.events[len(f.events)-2], f.events[len(f.events)-1]
	if s.cfg.ConfigRevision != 0 || changed.result != "access_changed" || allowed.id == "" || changed.id != allowed.id {
		t.Fatal("stale admin grant survived audit")
	}
	f.grant(t, "console", webauth.Admin)
	g.audit = func(e webDecision) error {
		if e.result == "settings_committed" {
			return errors.New("audit unavailable")
		}
		return f.gate.audit(e)
	}
	serveAccess(t, s.protectedHandler(s.routes(), g), post(), 503)
	if s.cfg.ConfigRevision != 0 || s.cfg.Targets[0].IsExcluded("alpha") {
		t.Fatal("settings changed without audit")
	}
	s.cfgPath = filepath.Join(t.TempDir(), "config.yaml")
	serveAccess(t, h, post(), 503)
	if _, err := os.Stat(s.cfgPath); !errors.Is(err, os.ErrNotExist) || s.cfg.ConfigRevision != 0 {
		t.Fatal("synthetic handler reached file-backed configuration")
	}
	s.cfgPath = ""
	serveAccess(t, h, post(), 303)
	if s.cfg.ConfigRevision != 1 || !s.cfg.Targets[0].IsExcluded("alpha") {
		t.Fatal("admin settings did not reach the local handler")
	}
	commit := f.events[len(f.events)-1]
	if commit.result != "settings_committed" || commit.before != 0 || commit.after != 1 || commit.target == "" || strings.Contains(commit.target, "alpha") || commit.id != f.events[len(f.events)-2].id {
		t.Fatalf("settings change missing correlated receipt: %+v", commit)
	}
}

func TestWebAccessConcurrentFormDispatchOnce(t *testing.T) {
	s, _, _ := newTestServer(t)
	f := newAccessFixture(t, "console", webauth.Admin)
	h := s.protectedHandler(s.routes(), f.gate)
	form := url.Values{"csrf_token": {f.session.token()}, "theme": {"dark"}}
	results := make(chan int, 8)
	for range cap(results) {
		go func() {
			w := httptest.NewRecorder()
			h.ServeHTTP(w, f.request("POST", "/settings/appearance", form))
			results <- w.Code
		}()
	}
	counts := map[int]int{}
	for range cap(results) {
		counts[<-results]++
	}
	if counts[303] != 1 || counts[403] != 7 {
		t.Fatalf("dispatch statuses %v", counts)
	}
}
