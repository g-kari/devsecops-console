package web

import (
	"net/http"
	"strings"
	"testing"

	"github.com/g-kari/dependabot-alert-notice/internal/store"
)

func TestQueueDetailAndDeploymentLinksIdentifyDependabotAlertsForSamePackage(t *testing.T) {
	srv, db := newFindingsAPITestServer(t)
	alerts := map[string]string{
		seedConsoleDependabot(t, db, "service", 41, "CVE-2099-0001"): "41",
		seedConsoleDependabot(t, db, "service", 42, "CVE-2099-0001"): "42",
	}
	for _, action := range []string{"環境を入力", "編集・追加"} {
		if action == "編集・追加" {
			for id := range alerts {
				if err := db.SaveFindingContext(t.Context(), store.FindingContext{FindingID: id, Environment: "demo"}); err != nil {
					t.Fatal(err)
				}
			}
		}
		for _, route := range []string{"/findings", "/findings?view=cve"} {
			body := nativeConsoleRequest(t, srv, http.MethodGet, route, http.StatusOK)
			if strings.Count(body, "　アラート ") != 2*len(alerts) {
				t.Errorf("%s: expected numbers only on detail and deployment links", route)
			}
			for id, number := range alerts {
				for prefix, label := range map[string]string{"/findings/": "synthetic-package", "/settings/finding-context/": action} {
					_, rest, found := strings.Cut(body, `href="`+prefix+id+"?")
					link, _, closed := strings.Cut(rest, "</a>")
					want := `<span class="assistive">　アラート ` + number + "</span>"
					if !found || !closed || !strings.Contains(link, label) || !strings.Contains(link, want) || strings.Count(link, "アラート ") != 1 {
						t.Errorf("%s: expected %s and alert %s once on link to %s%s", route, label, number, prefix, id)
					}
				}
			}
		}
	}
	body := nativeConsoleRequest(t, srv, http.MethodGet, "/findings?view=asset", http.StatusOK)
	if strings.Contains(body, "　アラート ") {
		t.Error("unexpected alert number in the asset view")
	}
}
