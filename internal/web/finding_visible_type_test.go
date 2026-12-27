package web

import (
	"net/http"
	"strings"
	"testing"

	"github.com/g-kari/dependabot-alert-notice/internal/store"
)

func TestTrivyTypeVisibleOnFindingLinks(t *testing.T) {
	srv, db := newFindingsAPITestServer(t)
	ids := sameNativeAssets(t, db)
	page, err := db.QueryFindingsPage(t.Context(), store.FindingQuery{Limit: 2})
	if err != nil || len(page.Items) != len(ids) {
		t.Fatalf("expected both Trivy findings, got %d: %v", len(page.Items), err)
	}
	for _, route := range []string{"/findings", "/findings?view=cve", "/security"} {
		body := nativeConsoleRequest(t, srv, http.MethodGet, route, http.StatusOK)
		for _, row := range page.Items {
			_, rest, found := strings.Cut(body, `<h3><a href="/findings/`+row.ID)
			link, _, closed := strings.Cut(rest, "</a>")
			want := `<span class="finding-reference" aria-hidden="true">trivy · ` + row.AssetType + `</span>`
			if !found || !closed || ids[row.AssetType] != row.AssetID || strings.Count(link, want) != 1 {
				t.Errorf("%s: finding %s should display %q once", route, row.ID, want)
			}
		}
	}
}
