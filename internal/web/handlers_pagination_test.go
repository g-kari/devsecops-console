package web

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/model"
	"github.com/g-kari/dependabot-alert-notice/internal/store"
)

// saveUniqueAlert はユニークなパッケージ・CVEのアラートをストアに保存するヘルパー
func saveUniqueAlert(s *store.Store, number int, pkg, cve string, sev model.Severity) {
	s.Save(&model.AlertRecord{
		Alert: model.Alert{
			Number:      number,
			PackageName: pkg,
			CVEID:       cve,
			Owner:       "testorg",
			Repo:        "testrepo",
			Severity:    sev,
			CreatedAt:   time.Now(),
		},
		State:      model.AlertStatePending,
		NotifiedAt: time.Now(),
	})
}

func TestDashboardFilteredGroupTotals(t *testing.T) {
	srv, s, _ := newTestServer(t)
	t.Cleanup(func() { _ = s.Close() })
	for i, pkg := range []string{"match-a", "match-b", "other"} {
		saveUniqueAlert(s, i+1, pkg, fmt.Sprintf("CVE-2024-%04d", i+1), model.SeverityHigh)
	}
	for _, tt := range []struct{ view, want string }{
		{"cve", "全 2 グループ / 1 ページ"},
		{"repo", "全 1 リポジトリ / 1 ページ"},
	} {
		w := httptest.NewRecorder()
		srv.handleDashboard(w, httptest.NewRequest(http.MethodGet, "/?q=match&view="+tt.view, nil))
		if strings.Count(w.Body.String(), tt.want) != 1 {
			t.Errorf("expected one result summary %q", tt.want)
		}
	}
}

func TestDashboardEmptySearchAndEmptyStore(t *testing.T) {
	for _, view := range []string{"cve", "repo"} {
		t.Run(view, func(t *testing.T) {
			srv, s, _ := newTestServer(t)
			t.Cleanup(func() { _ = s.Close() })
			path := "/?view=" + view
			render := func(url string) string {
				t.Helper()
				w := httptest.NewRecorder()
				srv.handleDashboard(w, httptest.NewRequest(http.MethodGet, url, nil))
				if w.Code != http.StatusOK {
					t.Fatalf("GET %s: status %d, want 200", url, w.Code)
				}
				return w.Body.String()
			}
			const noMatch = "検索条件に一致するアラートはありません"
			if body := render(path); !strings.Contains(body, "アラートなし") || strings.Contains(body, noMatch) {
				t.Error("empty store without search should show アラートなし only")
			}
			saveAlert(s, 1, "example", model.SeverityHigh)
			body := render(path + "&q=missing")
			if !strings.Contains(body, noMatch) || strings.Contains(body, "アラートなし") {
				t.Errorf("q=missing: expected %q instead of アラートなし", noMatch)
			}
			if !strings.Contains(body, `href="`+path+`#dashboard-view" class="btn btn-ghost btn-sm">クリア`) {
				t.Errorf("clear link should return to %s#dashboard-view", path)
			}
		})
	}
}

func TestDashboard_Pagination_Navigation(t *testing.T) {
	srv, s, _ := newTestServer(t)
	t.Cleanup(func() { _ = s.Close() })
	for i := 1; i <= dashboardPageSize+1; i++ {
		if !s.Save(&model.AlertRecord{
			Alert: model.Alert{
				Number: i, Owner: "testorg", Repo: fmt.Sprintf("repo-%03d", i),
				CVEID: fmt.Sprintf("CVE-2026-%04d", i), PackageName: "lodash",
				Severity: model.SeverityHigh, CreatedAt: time.Now(),
			},
			State: model.AlertStatePending, NotifiedAt: time.Now(),
		}) {
			t.Fatal("could not save test alert")
		}
	}
	for view, label := range map[string]string{"cve": "CVE別", "repo": "リポジトリ別"} {
		w := httptest.NewRecorder()
		srv.handleDashboard(w, httptest.NewRequest(http.MethodGet, "/?view="+view+"&page=5&q=lodash", nil))
		if !strings.Contains(w.Body.String(), `class="search-form field" data-page="2"`) {
			t.Errorf("view=%s: expected page 2 for refresh after clamping page 5", view)
		}
		for page, direction := range map[int]string{1: "次へ", 2: "前へ"} {
			req := httptest.NewRequest(http.MethodGet, fmt.Sprintf("/?view=%s&page=%d&q=lodash", view, page), nil)
			w := httptest.NewRecorder()
			srv.handleDashboard(w, req)
			_, tail, found := strings.Cut(w.Body.String(), `<nav class="pagination" aria-label="`+label+`のページ移動">`)
			nav, _, closed := strings.Cut(tail, "</nav>")
			target := 3 - page
			if !found || !closed || strings.Count(nav, "<a ") != 1 ||
				!strings.Contains(nav, fmt.Sprintf(`aria-label="%s、%dページ目"`, direction, target)) ||
				!strings.Contains(nav, fmt.Sprintf("view=%s&page=%d&q=lodash", view, target)) {
				t.Errorf("view=%s page=%d: unexpected navigation %s", view, page, nav)
			}
		}
	}
}

// TestDashboard_Pagination_DefaultPage1 はpage未指定でページ1が表示されることを確認
func TestDashboard_Pagination_DefaultPage1(t *testing.T) {
	srv, s, _ := newTestServer(t)
	// dashboardPageSize + 5 件のアラートを登録（別CVEなので別グループ）
	total := dashboardPageSize + 5
	for i := 1; i <= total; i++ {
		saveUniqueAlert(s, i, fmt.Sprintf("pkg-%03d", i), fmt.Sprintf("CVE-2024-%04d", i), model.SeverityHigh)
	}

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	w := httptest.NewRecorder()
	srv.handleDashboard(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", w.Code)
	}
	body := w.Body.String()
	// page 1 に dashboardPageSize 件目のパッケージが含まれる
	if !strings.Contains(body, fmt.Sprintf("pkg-%03d", dashboardPageSize)) {
		t.Errorf("page 1 should contain pkg-%03d", dashboardPageSize)
	}
	// page 1 に dashboardPageSize+1 件目は含まれない
	if strings.Contains(body, fmt.Sprintf("pkg-%03d", dashboardPageSize+1)) {
		t.Errorf("page 1 should NOT contain pkg-%03d", dashboardPageSize+1)
	}
}

// TestDashboard_Pagination_Page2 は?page=2で次のページが表示されることを確認
func TestDashboard_Pagination_Page2(t *testing.T) {
	srv, s, _ := newTestServer(t)
	total := dashboardPageSize + 5
	for i := 1; i <= total; i++ {
		saveUniqueAlert(s, i, fmt.Sprintf("pkg-%03d", i), fmt.Sprintf("CVE-2024-%04d", i), model.SeverityHigh)
	}

	req := httptest.NewRequest(http.MethodGet, "/?page=2", nil)
	w := httptest.NewRecorder()
	srv.handleDashboard(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", w.Code)
	}
	body := w.Body.String()
	// page 2 には dashboardPageSize+1 件目以降が含まれる
	if !strings.Contains(body, fmt.Sprintf("pkg-%03d", dashboardPageSize+1)) {
		t.Errorf("page 2 should contain pkg-%03d", dashboardPageSize+1)
	}
	// page 2 に page 1 のものは含まれない
	if strings.Contains(body, fmt.Sprintf("pkg-%03d", 1)) {
		t.Errorf("page 2 should NOT contain pkg-001 (page 1 item)")
	}
}

// TestDashboard_Pagination_InvalidPage はpage=0やpage=-1でpage=1にフォールバックすることを確認
func TestDashboard_Pagination_InvalidPage(t *testing.T) {
	srv, s, _ := newTestServer(t)
	for i := 1; i <= 5; i++ {
		saveUniqueAlert(s, i, fmt.Sprintf("pkg-%03d", i), fmt.Sprintf("CVE-2024-%04d", i), model.SeverityHigh)
	}

	for _, pageParam := range []string{"0", "-1", "abc"} {
		req := httptest.NewRequest(http.MethodGet, "/?page="+pageParam, nil)
		w := httptest.NewRecorder()
		srv.handleDashboard(w, req)
		if w.Code != http.StatusOK {
			t.Errorf("page=%s: status = %d, want 200", pageParam, w.Code)
		}
		body := w.Body.String()
		if !strings.Contains(body, "pkg-001") {
			t.Errorf("page=%s: should show page 1 content (pkg-001)", pageParam)
		}
	}
}

// TestDashboard_Pagination_ControlsShown はページングコントロールが表示されることを確認
func TestDashboard_Pagination_ControlsShown(t *testing.T) {
	srv, s, _ := newTestServer(t)
	total := dashboardPageSize + 1
	for i := 1; i <= total; i++ {
		saveUniqueAlert(s, i, fmt.Sprintf("pkg-%03d", i), fmt.Sprintf("CVE-2024-%04d", i), model.SeverityHigh)
	}

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	w := httptest.NewRecorder()
	srv.handleDashboard(w, req)

	body := w.Body.String()
	// ページネーションリンクが含まれること
	if !strings.Contains(body, "page=2") {
		t.Error("pagination controls should contain link to page=2")
	}
}

// TestDashboard_Pagination_RepoView はリポジトリ別ビューでもページングが効くことを確認
func TestDashboard_Pagination_RepoView(t *testing.T) {
	srv, s, _ := newTestServer(t)
	// 異なるリポジトリに1アラートずつ（dashboardPageSize+3件）
	total := dashboardPageSize + 3
	for i := 1; i <= total; i++ {
		s.Save(&model.AlertRecord{
			Alert: model.Alert{
				Number:      1,
				PackageName: "lodash",
				Owner:       "testorg",
				Repo:        fmt.Sprintf("repo-%03d", i),
				Severity:    model.SeverityHigh,
				CreatedAt:   time.Now(),
			},
			State:      model.AlertStatePending,
			NotifiedAt: time.Now(),
		})
	}

	req := httptest.NewRequest(http.MethodGet, "/?view=repo&page=2", nil)
	w := httptest.NewRecorder()
	srv.handleDashboard(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", w.Code)
	}
	body := w.Body.String()
	if !strings.Contains(body, fmt.Sprintf("全 %d リポジトリ / 2 ページ", total)) {
		t.Error("missing repository total across pages")
	}
	if !strings.Contains(body, fmt.Sprintf("repo-%03d", dashboardPageSize+1)) {
		t.Errorf("repo view page 2 should contain repo-%03d", dashboardPageSize+1)
	}
}
