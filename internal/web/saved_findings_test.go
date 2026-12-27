package web

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/g-kari/dependabot-alert-notice/internal/model"
)

func savedResults(t *testing.T, srv *Server, raw string, want int) string {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/findings/saved/results", nil)
	req.Header.Set(savedSearchHeader, raw)
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)
	if w.Code != want || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("saved results: status=%d want=%d cache=%q", w.Code, want, w.Header().Get("Cache-Control"))
	}
	return w.Body.String()
}

func TestSavedSearchShellDoesNotPersistOrAcceptURLFilters(t *testing.T) {
	srv, _ := newFindingsAPITestServer(t)
	page := findingsAPIRequest(t, srv, http.MethodGet, "/findings/saved", http.StatusOK)
	for _, text := range []string{"保存条件で再検索", "再読み込みすると消えます", "優先度や担当名での絞り込みはできません", `src="/findings/saved.js"`, `autocomplete="off"`} {
		if !strings.Contains(page.Body.String(), text) {
			t.Errorf("saved search shell missing %s", text)
		}
	}
	script := findingsAPIRequest(t, srv, http.MethodGet, "/findings/saved.js", http.StatusOK)
	if !strings.HasPrefix(script.Header().Get("Content-Type"), "text/javascript") {
		t.Fatal("script MIME")
	}
	for _, bad := range []string{"localStorage", "sessionStorage", "indexedDB", "document.cookie", "innerHTML", "EventSource"} {
		if strings.Contains(script.Body.String(), bad) {
			t.Errorf("unexpected %s", bad)
		}
	}
	for _, path := range []string{"/findings/saved", "/findings/saved/results"} {
		findingsAPIRequest(t, srv, http.MethodGet, path+"?q=test", http.StatusBadRequest)
		findingsAPIRequest(t, srv, http.MethodPost, path, http.StatusMethodNotAllowed)
	}
	for _, invalid := range []string{"", "q=a&q=b", "task=obsolete", "view=no", "owner=someone", "priority=1", "as_of=2026", "limit=201", "offset=-2", "q=token%3Aexample", "environment=%0D"} {
		savedResults(t, srv, invalid, http.StatusBadRequest)
	}
}

func TestSavedSearchReturnsToFirstWhenPreviousIsAlsoEmpty(t *testing.T) {
	srv, db := newFindingsAPITestServer(t)
	seedAPIFinding(t, db, "first", 1, model.SeverityHigh, "open")
	for _, tt := range []struct{ query, button string }{
		{"limit=1&offset=2", `data-offset="0">先頭へ`},
		{"limit=1&offset=1", `data-offset="0">前へ`},
		{"limit=1&offset=2&environment=not-recorded", ""},
	} {
		body := savedResults(t, srv, tt.query, http.StatusOK)
		if tt.button == "" {
			if strings.Contains(body, "data-offset=") {
				t.Error("no results should not offer empty pages")
			}
		} else if !strings.Contains(body, tt.button) || strings.Count(body, "data-offset=") != 1 {
			t.Errorf("%s: expected only %s", tt.query, tt.button)
		}
	}
}

func TestSavedSearchHeadingReportsDisplayedRange(t *testing.T) {
	srv, db := newFindingsAPITestServer(t)
	for i, name := range []string{"first", "second", "third"} {
		seedAPIFinding(t, db, name, i+1, model.SeverityHigh, "open")
	}
	for _, tt := range []struct{ query, heading string }{
		{"limit=2", "検索結果 3件（1–2 件目）"},
		{"limit=2&offset=2", "検索結果 3件（3–3 件目）"},
		{"view=focus&offset=1", "検索結果 3件（2–2 件目）"},
		{"limit=2&offset=4", "検索結果 3件（このページは0件）"},
		{"environment=not-recorded", "検索結果 0件"},
	} {
		body := savedResults(t, srv, tt.query, http.StatusOK)
		if !strings.Contains(body, `<h2 id="saved-heading" tabindex="-1">`+tt.heading+"</h2>") {
			t.Errorf("query %s: expected focusable heading %q", tt.query, tt.heading)
		}
	}
}

func TestSavedSearchFiltersBeforePagingAndReadsAgain(t *testing.T) {
	srv, db := newFindingsAPITestServer(t)
	seedAPIFinding(t, db, "early", 1, model.SeverityHigh, "open")
	seedAPIFinding(t, db, "later", 2, model.SeverityHigh, "fixed")
	query := "task=" + url.QueryEscape("利用中の版を確認") + "&limit=1&q=example%2F&source=dependabot&severity=high"
	before := nativeSnapshot(t, db)
	first := savedResults(t, srv, query, http.StatusOK)
	if !strings.Contains(first, "検索結果 1件") || !strings.Contains(first, "example/early") || strings.Contains(first, "example/later") {
		t.Fatal("action match was lost to paging")
	}
	if strings.Contains(first, "?list=") || strings.Contains(first, "?q=") || nativeSnapshot(t, db) != before {
		t.Fatal("search terms in URLs or mutated data")
	}
	seedAPIFinding(t, db, "fresh", 3, model.SeverityHigh, "open")
	before = nativeSnapshot(t, db)
	for _, view := range []string{"list", "action", "asset", "environment", "cve", "focus", "owner", "due"} {
		body := savedResults(t, srv, query+"&view="+view, http.StatusOK)
		if !strings.Contains(body, "検索結果 2件") || !strings.Contains(body, `data-offset="1"`) || !strings.Contains(body, "example/fresh") {
			t.Errorf("stale search results in view %s", view)
		}
	}
	result := savedResults(t, srv, "view=focus&limit=50&offset=1&source_status=active", http.StatusOK)
	if !strings.Contains(result, "example/early") || strings.Contains(result, "example/fresh") || !strings.Contains(result, `data-offset="0"`) {
		t.Fatal("focus must page by one")
	}
	if !strings.Contains(savedResults(t, srv, "environment=not-recorded", http.StatusOK), "検索結果 0件") {
		t.Fatal("missing environment misclassified")
	}
	if nativeSnapshot(t, db) != before {
		t.Fatal("search modified data")
	}
}

func TestSavedResultsIdentifySeparateAlertsForTheSamePackage(t *testing.T) {
	srv, db := newFindingsAPITestServer(t)
	ids := map[string]string{}
	for _, n := range []int{1, 2} {
		id := seedConsoleDependabot(t, db, "service", n, "CVE-2099-0001")
		ids[id] = strconv.Itoa(n)
	}
	f, h := privateFixture(t, srv, searchDB(t), "reader")
	item := privatePost(t, h, f, privateForm("初動確認", "severity=high&limit=1"), http.StatusOK)
	for mode, body := range map[string]string{
		"temporary": savedResults(t, srv, "view=cve", http.StatusOK),
		"private":   privateRun(t, h, f, item, 0, http.StatusOK) + privateRun(t, h, f, item, 1, http.StatusOK),
	} {
		for id, number := range ids {
			for _, prefix := range []string{"/findings/", "/settings/finding-context/"} {
				_, rest, ok := strings.Cut(body, `href="`+prefix+id+`"`)
				link, _, closed := strings.Cut(rest, "</a>")
				if !ok || !closed || !strings.Contains(link, "example/service") || !strings.Contains(link, "アラート "+number+"<") {
					t.Errorf("%s: %s%s missing context for alert %s", mode, prefix, id, number)
				}
			}
			if !strings.Contains(body, "example/service　アラート "+number+"</span></summary>") {
				t.Errorf("%s: record disclosure missing alert %s", mode, number)
			}
		}
	}
}
