package web

import (
	"html"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

func TestFindingViewsGroupOnlyVisibleRecordsAndKeepOriginals(t *testing.T) {
	srv, db := newFindingsAPITestServer(t)
	first := seedConsoleDependabot(t, db, "service", 1, "CVE-2099-0001")
	second := seedConsoleDependabot(t, db, "portal", 2, "CVE-2099-0001")
	third := seedConsoleDependabot(t, db, "worker", 3, "GHSA-synthetic-example")
	before := nativeSnapshot(t, db)
	for _, tc := range []struct {
		view   string
		groups int
		want   string
	}{
		{"list", 0, "最終検出順"},
		{"action", 1, "利用中の版を確認"},
		{"asset", 3, "example/portal（"},
		{"environment", 1, "環境別"},
		{"cve", 2, "CVE の指定なし"},
	} {
		body := nativeConsoleRequest(t, srv, http.MethodGet, "/findings?view="+tc.view, http.StatusOK)
		for _, want := range []string{tc.want, first, second, third, "このページ", "配備状況は未確認", `id="finding-view"`, `value="` + tc.view + `" selected`} {
			if !strings.Contains(body, want) {
				t.Errorf("%s missing %q", tc.view, want)
			}
		}
		if strings.Count(body, `class="finding-group-heading"`) != tc.groups || strings.Count(body, `class="finding-item"`) != 3 {
			t.Errorf("%s did not preserve all three records in %d groups", tc.view, tc.groups)
		}
	}
	body := nativeConsoleRequest(t, srv, http.MethodGet, "/findings?view=cve&limit=1", http.StatusOK)
	if strings.Count(body, `class="finding-item"`) != 1 || !strings.Contains(body, `rel="next" href="/findings?limit=1&amp;offset=1&amp;view=cve"`) {
		t.Fatal("page scope or selected view lost")
	}
	if nativeSnapshot(t, db) != before {
		t.Fatal("view selection changed stored data")
	}
}

func TestFindingFocusModePreservesListQueryAcrossDetailAndRelatedPages(t *testing.T) {
	srv, db := newFindingsAPITestServer(t)
	for i, repo := range []string{"service", "portal", "worker"} {
		seedConsoleDependabot(t, db, repo, i+1, "CVE-2099-0001")
	}
	query := "limit=25&offset=1&q=example%2F&source=dependabot&view=focus"
	body := nativeConsoleRequest(t, srv, http.MethodGet, "/findings?"+query, http.StatusOK)
	if strings.Count(body, `class="finding-item"`) != 1 {
		t.Fatal("focus mode did not load exactly one result")
	}
	for _, want := range []string{
		`rel="next" href="/findings?limit=25&amp;offset=2&amp;q=example%2F&amp;source=dependabot&amp;view=focus"`,
		`href="/api/v1/findings?limit=1&amp;offset=1&amp;q=example%2F&amp;source=dependabot"`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("missing focus link %q", want)
		}
	}
	_, item, ok := strings.Cut(body, `class="finding-item"`)
	if !ok {
		t.Fatal("missing focus result")
	}
	_, item, ok = strings.Cut(item, `href="/findings/`)
	link, _, _ := strings.Cut(item, `"`)
	if !ok || !strings.Contains(link, "?list="+url.QueryEscape(query)) {
		t.Fatal("detail link lost the result context")
	}
	detail := nativeConsoleRequest(t, srv, http.MethodGet, "/findings/"+html.UnescapeString(link)+"&limit=1", http.StatusOK)
	for _, want := range []string{`href="/findings?` + html.EscapeString(query) + `"`, `&amp;list=` + url.QueryEscape(query) + `&amp;offset=1#related`, `/related?limit=1"`} {
		if !strings.Contains(detail, want) {
			t.Errorf("detail missing %q", want)
		}
	}
}

func TestFindingViewsRejectUnknownOrDuplicateState(t *testing.T) {
	srv, db := newFindingsAPITestServer(t)
	id := seedConsoleDependabot(t, db, "service", 1, "CVE-2099-0001")
	for _, invalid := range []string{"view=", "view=rank", "view=asset&view=focus", "list=x", "view=cve&limit=0"} {
		nativeConsoleRequest(t, srv, http.MethodGet, "/findings?"+invalid, http.StatusBadRequest)
		nativeConsoleRequest(t, srv, http.MethodGet, "/findings/"+id+"?list="+url.QueryEscape(invalid), http.StatusBadRequest)
	}
	nativeConsoleRequest(t, srv, http.MethodGet, "/findings/"+id+"?list=https%3A%2F%2Fexample.invalid", http.StatusBadRequest)
	findingsAPIRequest(t, srv, http.MethodGet, "/api/v1/findings?view=focus", http.StatusBadRequest)
}
