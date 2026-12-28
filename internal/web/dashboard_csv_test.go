package web

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestDashboardRepoCSVButtonIdentifiesOwnerAndRepository(t *testing.T) {
	srv, s, _ := newTestServer(t)
	t.Cleanup(func() {
		if err := s.Close(); err != nil {
			t.Error(err)
		}
	})
	for _, owner := range []string{"org", "testorg"} {
		r := makeSearchRecord(owner, "shared", "pkg", "CVE-2026-1234", "", "")
		r.Alert.Number = 7
		r.Alert.HTMLURL = "https://github.com/" + owner + "/shared/security/dependabot/7"
		if !s.Save(r) {
			t.Fatalf("save %s/shared", owner)
		}
	}
	w := httptest.NewRecorder()
	srv.handleDashboard(w, httptest.NewRequest(http.MethodGet, "/?view=repo", nil))
	groups := strings.Split(w.Body.String(), `data-key="repo:`)[1:]
	if w.Code != http.StatusOK || len(groups) != 2 {
		t.Fatalf("status %d, got %d groups, want 200 and 2", w.Code, len(groups))
	}
	for i, group := range groups {
		target, _, _ := strings.Cut(group, `"`)
		summary, _, _ := strings.Cut(group, "</summary>")
		label := fmt.Sprintf(`id="repo-csv-target-%d" class="cve-pkg">%s</span>`, i, target)
		button := fmt.Sprintf(`id="repo-csv-%d" aria-labelledby="repo-csv-%d repo-csv-target-%d"`, i, i, i)
		if !strings.Contains(summary, label) || !strings.Contains(summary, button+`>CSVコピー</button>`) {
			t.Errorf("%s: CSV button should reference its current text and its own repository", target)
		}
	}
}

func TestDashboardCVECSVButtonIdentifiesAdvisory(t *testing.T) {
	srv, s, _ := newTestServer(t)
	t.Cleanup(func() {
		if err := s.Close(); err != nil {
			t.Error(err)
		}
	})
	for i, id := range []string{"CVE-2026-1111", "CVE-2026-2222", "GHSA-2345-6789-cfgh", ""} {
		r := makeSearchRecord("org", fmt.Sprintf("repo%d", i), "shared", id, "", "")
		if strings.HasPrefix(id, "GHSA-") {
			r.Alert.CVEID, r.Alert.GHSAID = "", id
		}
		r.Alert.Number = 7
		r.Alert.HTMLURL = "https://github.com/org/" + r.Alert.Repo + "/security/dependabot/7"
		if !s.Save(r) {
			t.Fatalf("save %s", id)
		}
	}
	w := httptest.NewRecorder()
	srv.handleDashboard(w, httptest.NewRequest(http.MethodGet, "/?view=cve", nil))
	groups := strings.Split(w.Body.String(), `data-key="cve:`)[1:]
	if w.Code != http.StatusOK || len(groups) != 4 {
		t.Fatalf("status %d, got %d groups, want 200 and 4", w.Code, len(groups))
	}
	for i, group := range groups {
		target, _, _ := strings.Cut(group, ":")
		summary, _, _ := strings.Cut(group, "</summary>")
		class := "cve-id"
		if target == "" {
			class, target = "cve-pkg", "shared"
		}
		label := fmt.Sprintf(`id="cve-csv-target-%d" class="%s">%s</span>`, i, class, target)
		button := fmt.Sprintf(`id="cve-csv-%d" aria-labelledby="cve-csv-%d cve-csv-target-%d"`, i, i, i)
		if !strings.Contains(summary, label) || !strings.Contains(summary, button+`>CSVコピー</button>`) {
			t.Errorf("%s: CSV button should reference its current text and its own advisory", target)
		}
	}
}
