package web

import (
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestSavedSearchVisibleAlertReferences(t *testing.T) {
	srv, db := newFindingsAPITestServer(t)
	labels := map[string]string{
		seedConsoleDependabot(t, db, "service", 42, "CVE-2099-0001"):  "dependabot #42",
		seedConsoleDependabot(t, db, "service", 420, "CVE-2099-0001"): "dependabot #420",
	}
	trivy, _ := seedConsoleTrivy(t, db)
	labels[trivy] = "trivy · container_image"
	browserQASeedSources(t, db, time.Date(2026, 11, 7, 18, 0, 0, 0, time.UTC))
	f, h := privateFixture(t, srv, searchDB(t), "reader")
	item := privatePost(t, h, f, privateForm("初動確認", "view=cve&limit=2"), http.StatusOK)
	var pages strings.Builder
	for offset := 0; offset < 5; offset += 2 {
		pages.WriteString(privateRun(t, h, f, item, offset, http.StatusOK))
	}
	for mode, body := range map[string]string{"temporary": savedResults(t, srv, "view=cve", http.StatusOK), "private": pages.String()} {
		for id, label := range labels {
			_, tail, ok := strings.Cut(body, `href="/findings/`+id+`"`)
			link, _, closed := strings.Cut(tail, "</a>")
			if !ok || !closed || strings.Count(link, `class="finding-reference" aria-hidden="true">`+label+"</span>") != 1 {
				t.Errorf("%s: finding %s should show %q once outside the accessible name", mode, id, label)
			}
		}
		for _, source := range []string{"github_code_scanning", "github_secret_scanning"} {
			if strings.Count(body, ">"+source+" #1</span>") != 1 {
				t.Errorf("%s: missing %s #1", mode, source)
			}
		}
	}
}
