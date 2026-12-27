package web

import (
	"net/http"
	"strings"
	"testing"

	"github.com/g-kari/dependabot-alert-notice/internal/store"
)

func TestDeploymentEditorIdentifiesTrivyAssetBeforeEditing(t *testing.T) {
	s, db := newFindingsAPITestServer(t)
	ids := sameNativeAssets(t, db)
	page, err := db.QueryFindingsPage(t.Context(), store.FindingQuery{Limit: 2})
	if err != nil || len(page.Items) != 2 {
		t.Fatalf("expected two Trivy findings: %v", err)
	}
	for _, row := range page.Items {
		if ids[row.AssetType] != row.AssetID {
			t.Fatalf("unexpected asset for %s: %s", row.AssetType, row.AssetID)
		}
		for _, existing := range []bool{false, true} {
			if existing {
				if err := db.SaveFindingContext(t.Context(), store.FindingContext{FindingID: row.ID, Environment: "prod"}); err != nil {
					t.Fatal(err)
				}
			}
			body := findingsAPIRequest(t, s, http.MethodGet, "/settings/finding-context/"+row.ID, http.StatusOK).Body.String()
			want := `<h1>環境と配備情報 <span class="finding-caption">種別 ` + row.AssetType + `</span></h1>`
			if !strings.Contains(body, want) {
				t.Errorf("finding %s (existing=%t): missing heading %q", row.ID, existing, want)
			}
		}
	}
	id := seedConsoleDependabot(t, db, "portal", 1, "CVE-2099-0001")
	body := findingsAPIRequest(t, s, http.MethodGet, "/settings/finding-context/"+id, http.StatusOK).Body.String()
	if !strings.Contains(body, "<h1>環境と配備情報</h1>") {
		t.Error("unexpected change to Dependabot heading")
	}
}
