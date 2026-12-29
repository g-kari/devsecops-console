package web

import (
	"fmt"
	"html"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/adapter"
	"github.com/g-kari/dependabot-alert-notice/internal/model"
)

func mixedAssetDetail(t *testing.T) (*Server, string, string) {
	t.Helper()
	srv, db := newFindingsAPITestServer(t)
	for i := 1; i <= 3; i++ {
		seedConsoleDependabot(t, db, "multi", i, "CVE-2099-0001")
	}
	at := time.Date(2026, 11, 9, 12, 0, 0, 0, time.UTC)
	const runID = "00000000-0000-4000-8000-000000000201"
	items, err := adapter.ParseCodeScanningJSON(strings.NewReader(`[{"number":1,"state":"open","rule":{"id":"synthetic/rule","security_severity_level":"high"},"tool":{"name":"Synthetic"},"most_recent_instance":{"location":{"path":"src/synthetic.go","start_line":1}}}]`), adapter.CodeScanningOptions{Repository: "example/multi", RunID: runID, ObservedAt: at})
	if err != nil {
		t.Fatal(err)
	}
	run := model.IngestRun{ID: runID, Connector: "github_code_scanning", Scope: "example/multi", StartedAt: at, FinishedAt: &at, Result: "success", Coverage: "partial", Cursor: "sha256:" + strings.Repeat("a", 64)}
	if _, err := db.ImportSecurityFindings(t.Context(), run, items); err != nil {
		t.Fatal(err)
	}
	return srv, items[0].Asset.ID, items[0].Finding.ID
}

func TestAssetDetailPaginationNamesMatchFilteredDestinations(t *testing.T) {
	srv, id, _ := mixedAssetDetail(t)
	for i := 4; i <= 5; i++ {
		seedConsoleDependabot(t, srv.store, "multi", i, "CVE-2099-0001")
	}
	path := func(offset int) string {
		return "/assets/" + id + "?assets_query=provider%3Dgithub%26offset%3D1&limit=2&offset=" + strconv.Itoa(offset) + "&source=dependabot"
	}
	for _, tc := range []struct {
		offset, target int
		rel, label     string
	}{
		{0, 2, "next", "次へ、3件目から4件目"},
		{2, 4, "next", "次へ、5件目"},
		{4, 2, "prev", "前へ、3件目から4件目"},
		{2, 0, "prev", "前へ、1件目から2件目"},
		{1, 0, "prev", "前へ、1件目から2件目"},
	} {
		body := nativeConsoleRequest(t, srv, http.MethodGet, path(tc.offset), http.StatusOK)
		want := fmt.Sprintf(`rel="%s" href="%s#asset-finding-first" aria-label="%s"`, tc.rel, path(tc.target), tc.label)
		if !strings.Contains(html.UnescapeString(body), want) {
			t.Errorf("offset %d: missing %s", tc.offset, want)
		}
	}
}

func TestAssetDetailPaginationTargetsFirstFindingOnly(t *testing.T) {
	srv, id, _ := mixedAssetDetail(t)
	for _, offset := range []string{"0", "2"} {
		body := nativeConsoleRequest(t, srv, http.MethodGet, "/assets/"+id+"?source=dependabot&limit=2&offset="+offset, http.StatusOK)
		_, first, ok := strings.Cut(body, `<h3><a href="/findings/`)
		link, _, closed := strings.Cut(first, "</a>")
		const target = `id="asset-finding-first"`
		if !ok || !closed || !strings.Contains(link, target+">") || strings.Count(body, target) != 1 {
			t.Errorf("offset %s: expected exactly one page target on the first finding link", offset)
		}
	}
}

func TestAssetDetailPaginationFocusRequiresActivatedNavigationWithFetchMetadata(t *testing.T) {
	srv, id, _ := mixedAssetDetail(t)
	for _, user := range []string{"?1", ""} {
		req := httptest.NewRequest(http.MethodGet, "/assets/"+id+"?source=dependabot&limit=1&offset=1", nil)
		req.Header.Set("Sec-Fetch-Mode", "navigate")
		if user != "" {
			req.Header.Set("Sec-Fetch-User", user)
		}
		w := httptest.NewRecorder()
		srv.Handler().ServeHTTP(w, req)
		body := w.Body.String()
		if w.Code != http.StatusOK || strings.Count(body, `#asset-finding-first" aria-label=`) != 2 ||
			strings.Contains(body, `id="asset-finding-first"`) != (user == "?1") {
			t.Errorf("Sec-Fetch-User %q: expected both page links and a focus target only on activation", user)
		}
	}
}

func TestAssetDetailStaleOffsetAfterRepositoryExclusion(t *testing.T) {
	srv, id, finding := mixedAssetDetail(t)
	path := "/assets/" + id + "?assets_query=provider%3Dgithub%26source%3Ddependabot&limit=1&offset="
	filters := "&severity=high&source_status=active"
	old := path + "3" + filters
	if body := nativeConsoleRequest(t, srv, http.MethodGet, old, http.StatusOK); !strings.Contains(body, "検索に一致 4 件") || !strings.Contains(body, `rel="prev"`) {
		t.Fatal("expected last page of four mixed findings")
	}
	req := httptest.NewRequest(http.MethodPost, "/settings/repositories/exclude", strings.NewReader("owner=example&repo=multi&csrf_token=test"))
	req.AddCookie(&http.Cookie{Name: "csrf_token", Value: "test"})
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("exclude status %d", rec.Code)
	}
	first := path + "0" + filters
	for _, target := range []string{old, path + "1" + filters} {
		w := httptest.NewRecorder()
		srv.Handler().ServeHTTP(w, httptest.NewRequest(http.MethodGet, target, nil))
		if w.Code != http.StatusSeeOther || w.Header().Get("Location") != first {
			t.Errorf("%s: status %d location %q, want 303 to %s", target, w.Code, w.Header().Get("Location"), first)
		}
	}
	body := nativeConsoleRequest(t, srv, http.MethodGet, first, http.StatusOK)
	if !strings.Contains(body, "検索に一致 1 件") || !strings.Contains(body, `href="/findings/`+finding+`"`) || strings.Contains(body, `rel="prev"`) {
		t.Error("expected only the surviving Code Scanning finding")
	}
	empty := nativeConsoleRequest(t, srv, http.MethodGet, old+"&source=dependabot", http.StatusOK)
	if !strings.Contains(empty, "検索に一致 0 件") || strings.Contains(empty, `rel="prev"`) {
		t.Error("empty filter should have no previous page")
	}
	for _, page := range []string{body, empty} {
		if !strings.Contains(page, "現在の監視範囲") || strings.Contains(page, "保存済みの検索結果") {
			t.Error("asset count must describe the current monitoring scope, not a saved result")
		}
	}
}
