package web

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestRepositoryExclusionImmediatelyChangesExistingFindings(t *testing.T) {
	srv, db := newFindingsAPITestServer(t)
	hide := seedConsoleDependabot(t, db, "excluded", 1, "CVE-2099-0001")
	keep := seedConsoleDependabot(t, db, "kept", 2, "CVE-2099-0001")
	before := nativeSnapshot(t, db)
	handler := srv.Handler()
	change := func(operation string) {
		t.Helper()
		values := url.Values{"owner": {"EXAMPLE"}, "repo": {"Excluded"}, "csrf_token": {"test"}}
		req := httptest.NewRequest(http.MethodPost, "/settings/repositories/"+operation, strings.NewReader(values.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.AddCookie(&http.Cookie{Name: "csrf_token", Value: "test"})
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		if w.Code != http.StatusSeeOther {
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
	change("exclude")
	if got := page(); got.Total != 1 || len(got.Items) != 1 || got.Items[0].ID != keep {
		t.Fatalf("after exclusion: %+v", got)
	}
	for _, path := range []string{"/findings", "/findings/actions", "/security"} {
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
	change("include")
	if got := page(); got.Total != 2 || len(got.Items) != 2 {
		t.Fatalf("after restoring monitoring: %+v", got)
	}
	if nativeSnapshot(t, db) != before {
		t.Error("changing monitoring altered retained evidence or source status")
	}
}
