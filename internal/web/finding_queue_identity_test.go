package web

import (
	"net/http"
	"strings"
	"testing"

	"github.com/g-kari/dependabot-alert-notice/internal/store"
)

func TestQueueIdentifiesTrivyAssetAndDeploymentLinksByType(t *testing.T) {
	srv, db := newFindingsAPITestServer(t)
	ids := sameNativeAssets(t, db)
	page, err := db.QueryFindingsPage(t.Context(), store.FindingQuery{Limit: 2})
	if err != nil || len(page.Items) != 2 {
		t.Fatalf("expected two Trivy findings, got %d: %v", len(page.Items), err)
	}
	for _, action := range []string{"環境を入力", "編集・追加"} {
		if action == "編集・追加" {
			for _, row := range page.Items {
				if err := db.SaveFindingContext(t.Context(), store.FindingContext{FindingID: row.ID, Environment: "demo"}); err != nil {
					t.Fatal(err)
				}
			}
		}
		for _, route := range []string{"/findings", "/findings?view=cve"} {
			body := nativeConsoleRequest(t, srv, http.MethodGet, route, http.StatusOK)
			for _, row := range page.Items {
				kind := "<span class=\"assistive\">　種別 " + row.AssetType + "</span>"
				for href, label := range map[string]string{
					"/assets/" + ids[row.AssetType] + `"`:       row.AssetNativeID,
					"/settings/finding-context/" + row.ID + "?": action,
				} {
					_, rest, found := strings.Cut(body, `href="`+href)
					link, _, closed := strings.Cut(rest, "</a>")
					if !found || !closed || !strings.Contains(link, label) || strings.Count(link, kind) != 1 {
						t.Errorf("%s: expected %s and type %s once on link to %s", route, label, row.AssetType, href)
					}
				}
			}
		}
	}
}
