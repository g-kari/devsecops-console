package web

import (
	"net/http"
	"strings"
	"testing"
)

func TestQueueDetailLinksIdentifyDependabotAlertsForSamePackage(t *testing.T) {
	srv, db := newFindingsAPITestServer(t)
	alerts := map[string]string{
		seedConsoleDependabot(t, db, "service", 41, "CVE-2099-0001"): "41",
		seedConsoleDependabot(t, db, "service", 42, "CVE-2099-0001"): "42",
	}
	for _, route := range []string{"/findings", "/findings?view=cve"} {
		body := nativeConsoleRequest(t, srv, http.MethodGet, route, http.StatusOK)
		if strings.Count(body, "　アラート ") != len(alerts) {
			t.Errorf("%s: expected alert numbers only on the two detail links", route)
		}
		for id, number := range alerts {
			_, rest, found := strings.Cut(body, `href="/findings/`+id+"?")
			link, _, closed := strings.Cut(rest, "</a>")
			want := `<span class="assistive">　アラート ` + number + "</span>"
			if !found || !closed || !strings.Contains(link, want) || strings.Count(link, "アラート ") != 1 {
				t.Errorf("%s: expected alert %s once on detail link for %s", route, number, id)
			}
		}
	}
	body := nativeConsoleRequest(t, srv, http.MethodGet, "/findings?view=asset", http.StatusOK)
	if strings.Contains(body, "　アラート ") {
		t.Error("unexpected alert number in the asset view")
	}
}
