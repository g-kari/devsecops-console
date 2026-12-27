package web

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/store"
)

func TestRepositoryExclusionImmediatelyChangesExistingFindings(t *testing.T) {
	srv, db := newFindingsAPITestServer(t)
	hide := seedConsoleDependabot(t, db, "excluded", 1, "CVE-2099-0001")
	keep := seedConsoleDependabot(t, db, "kept", 2, "CVE-2099-0001")

	handler := srv.Handler()
	change := func(operation string) {
		t.Helper()
		values := url.Values{"owner": {"EXAMPLE"}, "repo": {"Excluded"}, "csrf_token": {"test"}}
		req := httptest.NewRequest(http.MethodPost, "/settings/repositories/"+operation, strings.NewReader(values.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.AddCookie(&http.Cookie{Name: "csrf_token", Value: "test"})
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/settings#observed-repos" {
			t.Fatalf("%s status=%d, want 303", operation, w.Code)
		}
	}
	page := func() findingAPIPage {
		t.Helper()
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/v1/findings?source=dependabot", nil))
		if w.Code != http.StatusOK {
			t.Fatalf("list status=%d, want 200", w.Code)
		}
		return decodeFindingPage(t, w)
	}
	if got := page(); got.Total != 2 {
		t.Fatalf("before exclusion: %+v", got)
	}
	checkAssets := func(excluded bool) {
		t.Helper()
		for _, path := range []string{"/assets", "/api/v1/assets"} {
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
			if w.Code != http.StatusOK {
				t.Fatalf("%s status %d", path, w.Code)
			}
			body := w.Body.String()
			if strings.Contains(body, "example/excluded") == excluded || !strings.Contains(body, "example/kept") {
				t.Errorf("%s: wrong inventory after exclusion=%t", path, excluded)
			}
		}
	}
	at := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	for _, repo := range []string{"excluded", "kept"} {
		run, err := db.StartIngestRun(t.Context(), "dependabot", "example/"+repo, at)
		if err != nil {
			t.Fatal(err)
		}
		if err := db.FinishIngestRun(t.Context(), run.ID, "success", "full", "", at.Add(time.Second)); err != nil {
			t.Fatal(err)
		}
	}
	checkStatus := func(excluded bool) {
		t.Helper()
		for _, path := range []string{"/api/v1/connectors/status", "/api/v2/connectors/status", "/integrations"} {
			w := findingsAPIRequest(t, srv, http.MethodGet, path+"?source=dependabot&as_of=2026-12-17T01:00:00Z", 200)
			body := w.Body.String()
			if strings.Contains(body, "example/excluded") == excluded || !strings.Contains(body, "example/kept") {
				t.Errorf("%s excluded=%t", path, excluded)
			}
		}
	}
	before := nativeSnapshot(t, db)
	checkStatus(false)
	checkAssets(false)
	change("exclude")
	checkAssets(true)
	checkStatus(true)
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		req := httptest.NewRequest(method, "/settings/finding-context/"+hide, strings.NewReader("csrf_token=test&operation=save&environment=test&revision=0"))
		req.AddCookie(&http.Cookie{Name: "csrf_token", Value: "test"})
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/findings/"+hide {
			t.Fatalf("stale %s editor did not return to history: %d", method, rec.Code)
		}
	}
	reportResult := httptest.NewRecorder()
	handler.ServeHTTP(reportResult, httptest.NewRequest(http.MethodGet, "/reports/vulnerabilities?repo=example/excluded&page=2", nil))
	report := reportResult.Body.String()
	if !strings.Contains(report, "指定したリポジトリは監視対象外") || !strings.Contains(report, "0 件・CVE 0 件 ／ 1 ページ") {
		t.Error("out-of-scope repository retained report counts or pagination")
	}
	if got := page(); got.Total != 1 || len(got.Items) != 1 || got.Items[0].ID != keep {
		t.Fatalf("after exclusion: %+v", got)
	}
	for _, path := range []string{"/findings", "/findings/actions", "/security", "/security?today=1"} {
		body := nativeConsoleRequest(t, srv, http.MethodGet, path, http.StatusOK)
		if strings.Contains(body, hide) || !strings.Contains(body, keep) {
			t.Errorf("%s: expected only the monitored finding", path)
		}
	}
	results := savedResults(t, srv, "source=dependabot", http.StatusOK)
	if strings.Contains(results, hide) || !strings.Contains(results, keep) {
		t.Error("saved search did not reflect the updated monitoring policy")
	}
	related := decodeFindingPage(t, findingsAPIRequest(t, srv, http.MethodGet, "/api/v1/findings/"+keep+"/related", http.StatusOK))
	if related.Total != 0 || len(related.Items) != 0 {
		t.Errorf("excluded related findings: %+v", related)
	}
	findingsAPIRequest(t, srv, http.MethodGet, "/api/v1/findings/"+hide, http.StatusOK)
	for _, suffix := range []string{"", "?list=limit%3D5"} {
		history := nativeConsoleRequest(t, srv, http.MethodGet, "/findings/"+hide+suffix, http.StatusOK)
		if !strings.Contains(history, "監視対象外の保存履歴") || strings.Contains(history, "この資産で次に確認すること") || strings.Contains(history, "linear preview") ||
			strings.Contains(history, "case create") || strings.Contains(history, "priority-preview") {
			t.Error("bookmark should show retained history without active prompts")
		}
	}
	historyPage := nativeConsoleRequest(t, srv, http.MethodGet, "/findings/"+hide+"?offset=1&limit=1&list=limit%3D5", http.StatusOK)
	_, prev, ok := strings.Cut(historyPage, `rel="prev" href="`)
	link, _, _ := strings.Cut(prev, `"`)
	if !ok || !strings.Contains(link, "list=limit%3D5") {
		t.Error("related page lost the original list filters")
	}
	change("include")
	checkStatus(false)
	checkAssets(false)
	if strings.Contains(nativeConsoleRequest(t, srv, http.MethodGet, "/findings/"+hide, http.StatusOK), "監視対象外の保存履歴") {
		t.Error("restored repository still shown as historical")
	}
	if got := page(); got.Total != 2 || len(got.Items) != 2 {
		t.Fatalf("after restoring monitoring: %+v", got)
	}
	if nativeSnapshot(t, db) != before {
		t.Error("changing monitoring altered retained evidence or source status")
	}
}

func TestFindingScopeCanceledWhileSavingConfiguration(t *testing.T) {
	srv, _ := newFindingsAPITestServer(t)
	req := httptest.NewRequest(http.MethodGet, "/security", nil)
	ctx, cancel := context.WithCancel(req.Context())
	cancel()
	srv.cfgMu.Lock()
	defer srv.cfgMu.Unlock()
	done := make(chan *http.Request, 1)
	go func() { done <- srv.withFindingScope(req.WithContext(ctx)) }()
	select {
	case got := <-done:
		if got != nil {
			t.Fatal("canceled request continued without a valid monitoring scope")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("monitoring snapshot ignored cancellation")
	}
}

func TestTodayViewValidationAndPrivacy(t *testing.T) {
	srv, db := newFindingsAPITestServer(t)
	id := seedConsoleDependabot(t, db, "repo", 1, "CVE-2099-1234")
	at := srv.consoleTime()
	_, err := db.RecordInvestigation(t.Context(), store.InvestigationChange{Action: "create", Name: "private-title", Owner: "private-owner", Reason: "private-reason", Actor: "private-user", Due: at.Add(time.Hour), Findings: []string{id}}, at)
	if err != nil {
		t.Fatal(err)
	}
	body := nativeConsoleRequest(t, srv, "GET", "/security?today=1&owner=1", 200)
	if !strings.Contains(body, id) || strings.Contains(body, "private-") || !strings.Contains(body, "本番影響未確認") {
		t.Error("assignment, privacy, or uncertainty")
	}
	const guidance = "監視範囲や案件が変わると、同じ番号が別の担当を指すことがあります。"
	form, _, _ := strings.Cut(body, "</form>")
	if !strings.Contains(form, `<label for="today-owner" id="today-owner-note">`+guidance+`</label>`) ||
		!strings.Contains(body, `<h2 id="today-count" aria-describedby="today-owner-note">`) ||
		strings.Count(body, guidance) != 1 {
		t.Error("owner selection and result heading should share one visible numbering explanation")
	}
	for _, q := range []string{"owner=0", "due=review", "due=overdue"} {
		if strings.Contains(nativeConsoleRequest(t, srv, "GET", "/security?today=1&"+q, 200), id) {
			t.Error(q)
		}
	}
	for _, q := range []string{"owner=-1", "owner=1&owner=2", "due=bad", "today=2", "offset=-1"} {
		findingsAPIRequest(t, srv, "GET", "/security?today=1&"+q, 400)
	}
}

func TestExcludedFindingHistoryOffersSettingsOnlyOnLocalHandler(t *testing.T) {
	s, db := newFindingsAPITestServer(t)
	id := seedConsoleDependabot(t, db, "service", 7, "CVE-2099-0001")
	f, h := privateFixture(t, s, searchDB(t), "reader")
	item := privatePost(t, h, f, privateForm("初動確認", "severity=high&limit=10"), http.StatusOK)
	path := "/findings/" + id
	if !strings.Contains(privateRun(t, h, f, item, 0, http.StatusOK), "href=\""+path+"\"") {
		t.Fatal("missing detail link before exclusion")
	}
	postInventoryForm(t, s, "/settings/repositories/exclude", "owner=example&repo=service", http.StatusSeeOther)
	serveAccess(t, h, f.request("GET", "/settings", nil), http.StatusForbidden)
	history := serveAccess(t, h, f.request("GET", path, nil), http.StatusOK).Body.String()
	const link = "href=\"/settings#monitor-targets\""
	if !strings.Contains(history, "監視対象外の保存履歴") || strings.Contains(history, link) || !strings.Contains(history, "監視設定は管理者に確認してください。") {
		t.Error("protected history should direct readers to an administrator instead of forbidden settings")
	}
	if !strings.Contains(nativeConsoleRequest(t, s, "GET", path, http.StatusOK), link) {
		t.Error("local history lost the monitoring settings link")
	}
}
