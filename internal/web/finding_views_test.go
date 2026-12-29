package web

import (
	"html"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/g-kari/dependabot-alert-notice/internal/store"
)

func TestFindingLinkContextDistinguishesAssets(t *testing.T) {
	srv, db := newFindingsAPITestServer(t)
	for i, repo := range []string{"service", "portal"} {
		seedConsoleDependabot(t, db, repo, i+1, "CVE-2099-0001")
	}
	for _, route := range []string{"/security", "/findings", "/findings?view=cve"} {
		body := nativeConsoleRequest(t, srv, http.MethodGet, route, http.StatusOK)
		for _, repo := range []string{"service", "portal"} {
			label := `<span class="assistive">　資産 example/` + repo + "　検出元 dependabot</span>"
			if strings.Count(body, label) != 1 {
				t.Errorf("%s missing unique link context for %s", route, repo)
				continue
			}
			before, after, _ := strings.Cut(body, label)
			start := strings.LastIndex(before, "<h3><a ")
			if start < 0 || !strings.HasPrefix(strings.TrimSpace(after), "</a></h3>") ||
				strings.Contains(before[start:], "</a>") || !strings.Contains(before[start:], "CVE-2099-0001") {
				t.Errorf("%s context for %s outside finding link", route, repo)
			}
		}
	}
}

func TestOverviewLinksDistinguishDependabotAlertsOnSameAsset(t *testing.T) {
	srv, db := newFindingsAPITestServer(t)
	ids := map[int]string{}
	for _, n := range []int{42, 44} {
		ids[n] = seedConsoleDependabot(t, db, "service", n, "CVE-2099-0001")
	}
	body := nativeConsoleRequest(t, srv, http.MethodGet, "/security", http.StatusOK)
	for n, id := range ids {
		_, tail, found := strings.Cut(body, `<h3><a href="/findings/`+id+`">`)
		link, _, closed := strings.Cut(tail, "</a>")
		number := `<span class="assistive">　アラート ` + strconv.Itoa(n) + "</span>"
		if !found || !closed || !strings.Contains(link, number) || strings.Count(link, "アラート ") != 1 ||
			!strings.Contains(link, "資産 example/service　検出元 dependabot") {
			t.Errorf("overview link for %s should identify alert #%d once, got %q", id, n, link)
		}
	}
}

func TestFindingLinkContextDistinguishesTrivyAssetTypes(t *testing.T) {
	srv, db := newFindingsAPITestServer(t)
	ids := sameNativeAssets(t, db)
	page, err := db.QueryFindingsPage(t.Context(), store.FindingQuery{Limit: 2})
	if err != nil || len(page.Items) != 2 {
		t.Fatalf("expected two Trivy findings, got %d: %v", len(page.Items), err)
	}
	for _, route := range []string{"/security", "/findings", "/findings?view=cve"} {
		body := nativeConsoleRequest(t, srv, http.MethodGet, route, http.StatusOK)
		for _, row := range page.Items {
			_, rest, found := strings.Cut(body, `<h3><a href="/findings/`+row.ID)
			link, _, closed := strings.Cut(rest, "</a>")
			if !found || !closed || row.AssetID != ids[row.AssetType] {
				t.Fatalf("%s: missing finding link for %s (%s)", route, row.ID, row.AssetType)
			}
			context := "資産 " + row.AssetNativeID + "　検出元 trivy"
			kind := `<span class="assistive">　種別 ` + row.AssetType + "</span>"
			if !strings.Contains(link, context) || strings.Count(link, kind) != 1 {
				t.Errorf("%s: link for %s should identify %s once", route, row.ID, row.AssetType)
			}
		}
	}
}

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

func TestFindingStatusShortcutPreservesSearchAndRestartsAtFirstPage(t *testing.T) {
	srv, db := newFindingsAPITestServer(t)
	seedConsoleDependabot(t, db, "portal", 1, "CVE-2099-0001")
	for _, tc := range []struct{ status, href, label string }{
		{"", "/findings?limit=5&amp;offset=0&amp;q=portal&amp;source=dependabot&amp;source_status=active&amp;view=asset", "検出中のみ"},
		{"&source_status=active", "/findings?limit=5&amp;offset=0&amp;q=portal&amp;source=dependabot&amp;view=asset", "全状態を表示"},
		{"&source_status=resolved", "/findings?limit=5&amp;offset=0&amp;q=portal&amp;source=dependabot&amp;view=asset", "全状態を表示"},
	} {
		body := nativeConsoleRequest(t, srv, http.MethodGet, "/findings?view=asset&limit=5&offset=5&q=portal&source=dependabot"+tc.status, http.StatusOK)
		if !strings.Contains(body, `href="`+tc.href+`">`+tc.label+`</a>`) {
			t.Errorf("filter %q missing %s link to %s", tc.status, tc.label, tc.href)
		}
	}
	page := nativeConsoleRequest(t, srv, http.MethodGet, "/findings?source_status=active", http.StatusOK)
	_, row, ok := strings.Cut(page, `<article class="finding-item">`)
	brief, info, hasDetails := strings.Cut(row, `<details class="finding-origin">`)
	if !ok || !hasDetails || !strings.Contains(brief, "example/portal") || !strings.Contains(brief, "利用中の版を確認") || !strings.Contains(brief, "配備状況は未確認") {
		t.Fatal("missing visible asset, next action or reason")
	}
	for _, key := range []string{"<dt>EPSS</dt>", "<dt>KEV</dt>", "<dt>Finding ID</dt>", "<dt>ローカルトリアージ</dt>"} {
		if strings.Contains(brief, key) || !strings.Contains(info, key) {
			t.Errorf("%s must remain inside the record disclosure", key)
		}
	}
}

func TestFindingColumnsPreserveSelectionAndDistinguishRecordedVersions(t *testing.T) {
	srv, db := newFindingsAPITestServer(t)
	id := seedConsoleDependabot(t, db, "portal", 1, "CVE-2099-0001")
	seedConsoleDependabot(t, db, "worker", 2, "CVE-2099-0001")
	before := nativeSnapshot(t, db)
	for _, query := range []string{"", "limit=25&offset=0&q=portal&view=asset", "limit=25&offset=0&view=cve"} {
		body := nativeConsoleRequest(t, srv, http.MethodGet, "/findings?"+query, http.StatusOK)
		prefix := "/findings/" + id + "?list="
		_, rest, ok := strings.Cut(body, `href="`+prefix)
		if !ok || !strings.Contains(body, `id="row-`+id+`"`) {
			t.Fatalf("list %q missing contextual link or return anchor", query)
		}
		params, _, _ := strings.Cut(rest, `"`)
		detail := nativeConsoleRequest(t, srv, http.MethodGet, prefix+html.UnescapeString(params), http.StatusOK)
		for _, part := range []string{
			`class="fc-pane fc-queue"`, `id="row-` + id + `" aria-current="true"`,
			`class="fc-pane fc-decision"`, `href="#versions"`, `id="versions"`,
			`<nav class="investigation-rail" aria-label="調査の切り替え">`, `href="#summary"`,
			`href="#original"`, `id="original"`, `href="#events"`, `id="events"`,
			`#row-` + id + `"`, "配備記録", "実際の配備版", "未確認", "AI要約・和訳", "監査結果",
		} {
			if !strings.Contains(detail, part) {
				t.Errorf("context %q missing %q", query, part)
			}
		}
		if query != "" && !strings.Contains(detail, html.EscapeString(query)+"#row-"+id) {
			t.Errorf("return lost list query %q", query)
		}
		if query == "" && !strings.Contains(detail, "前の案件") && !strings.Contains(detail, "次の案件") {
			t.Error("no adjacent item in a two-row list")
		}
	}
	// A previously selected finding may no longer match after an update.
	body := nativeConsoleRequest(t, srv, http.MethodGet, "/findings/"+id+"?list=q%3Dworker", http.StatusOK)
	if !strings.Contains(body, "現在のページにはありません") || strings.Contains(body, `aria-current="true"`) {
		t.Fatal("wrong selection when the queue no longer contains the requested item")
	}
	if nativeSnapshot(t, db) != before {
		t.Fatal("browsing columns modified saved data")
	}
}
