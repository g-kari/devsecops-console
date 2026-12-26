package web

import (
	"cmp"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestDashboardAlertLinksAndButtonsIdentifyTargets(t *testing.T) {
	srv, s, _ := newTestServer(t)
	t.Cleanup(func() {
		if err := s.Close(); err != nil {
			t.Error(err)
		}
	})
	alerts := []struct {
		owner     string
		number    int
		cve, ghsa string
	}{
		{"org", 1, "CVE-2026-1234", ""},
		{"testorg", 1, "CVE-2026-1234", ""},
		{"org", 2, "CVE-2026-1234", ""},
		{"org", 3, "", "GHSA-abcd-efgh-ijkl"},
		{"org", 4, "", ""},
	}
	ids := make([]int, len(alerts))
	for i, a := range alerts {
		r := makeSearchRecord(a.owner, "app", "pkg", a.cve, a.ghsa, "")
		r.Alert.Number = a.number
		if a.number != 4 {
			r.Alert.HTMLURL = fmt.Sprintf("https://github.com/%s/app/security/dependabot/%d", a.owner, a.number)
		}
		if !s.Save(r) {
			t.Fatalf("save alert %+v", a)
		}
		ids[i] = r.Alert.ID
	}
	for _, view := range []string{"cve", "repo"} {
		w := httptest.NewRecorder()
		srv.handleDashboard(w, httptest.NewRequest(http.MethodGet, "/?view="+view, nil))
		body := w.Body.String()
		if w.Code != http.StatusOK || strings.Count(body, `class="gh-link"`) != 4 {
			t.Fatalf("%s: status %d, expected four external links", view, w.Code)
		}
		for i, a := range alerts {
			repo := a.owner + "/app"
			visible, context := repo, "pkg"
			if view == "repo" {
				visible, context = context, visible
			}
			suffix := fmt.Sprintf("、アラート #%d", a.number)
			if id := cmp.Or(a.cve, a.ghsa); id != "" {
				suffix = "、" + id + suffix
			}
			detail := fmt.Sprintf(`href="/alerts/%d" class="repo-link" aria-label="%s、%s%s">%s</a>`, ids[i], visible, context, suffix, visible)
			if !strings.Contains(body, detail) {
				t.Errorf("%s: missing %s", view, detail)
			}
			for _, action := range []struct{ path, label string }{
				{"approve", "承認"},
				{"reject", "却下"},
			} {
				form := fmt.Sprintf(`<form method="POST" action="/alerts/%d/%s" class="inline-form">`, ids[i], action.path)
				button := fmt.Sprintf(`aria-label="%s、%s、pkg%s">%s</button>`, action.label, repo, suffix, action.label)
				_, rest, found := strings.Cut(body, form)
				content, _, closed := strings.Cut(rest, "</form>")
				if !found || !closed || !strings.Contains(content, button) {
					t.Errorf("%s: expected %s in %s", view, button, form)
				}
			}
			if a.number == 4 {
				continue
			}
			external := fmt.Sprintf(`href="https://github.com/%s/security/dependabot/%d" target="_blank" rel="noopener" class="gh-link" title="GitHubで開く" aria-label="GitHubで開く、%s、pkg%s">↗</a>`, repo, a.number, repo, suffix)
			if !strings.Contains(body, external) {
				t.Errorf("%s: missing %s", view, external)
			}
		}
	}
}
