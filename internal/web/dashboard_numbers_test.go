package web

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/g-kari/dependabot-alert-notice/internal/model"
)

func TestDashboardVisibleAlertNumbers(t *testing.T) {
	var srv Server
	var records []*model.AlertRecord
	for _, a := range []struct {
		number     int
		repo, path string
	}{
		{17, "app", "app/package-lock.json"},
		{18, "app", "docs/package-lock.json"},
		{42, "other", "package-lock.json"},
		{0, "missing", ""},
	} {
		r := makeSearchRecord("org", a.repo, "@demo/lib", "CVE-2026-1234", "", "")
		r.Alert.Number = a.number
		r.Alert.ManifestPath = a.path
		if a.number > 0 {
			r.Alert.HTMLURL = fmt.Sprintf("https://github.com/org/%s/security/dependabot/%d", a.repo, a.number)
		}
		r.Alert.ID = len(records) + 1
		records = append(records, r)
	}
	for _, view := range []string{"cve", "repo"} {
		w := httptest.NewRecorder()
		srv.render(w, httptest.NewRequest(http.MethodGet, "/?view="+view, nil), "dashboard.html", map[string]any{
			"ViewMode": view, "CVEGroups": groupByCVE(records), "RepoGroups": groupByRepo(records), "Pagination": PaginationInfo{TotalItems: len(records), Page: 1, TotalPages: 1},
		})
		body := w.Body.String()
		if w.Code != http.StatusOK || strings.Count(body, `class="alert-number"`) != len(records) {
			t.Errorf("%s: status %d, want %d alert number cells", view, w.Code, len(records))
		}
		for _, r := range records {
			label := "—"
			if r.Alert.Number > 0 {
				label = fmt.Sprintf("#%d", r.Alert.Number)
			}
			_, tail, found := strings.Cut(body, fmt.Sprintf(`href="/alerts/%d"`, r.Alert.ID))
			row, _, _ := strings.Cut(tail, "</tr>")
			if !found || !strings.Contains(row, `<td class="alert-number">`+label+`</td>`) {
				t.Errorf("%s: alert ID %d missing number cell %q", view, r.Alert.ID, label)
			}
		}
	}
}
