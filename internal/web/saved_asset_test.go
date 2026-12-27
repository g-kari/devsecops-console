package web

import (
	"crypto/sha256"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/adapter"
	"github.com/g-kari/dependabot-alert-notice/internal/model"
	"github.com/g-kari/dependabot-alert-notice/internal/store"
)

func sameNativeAssets(t *testing.T, db *store.Store) map[string]string {
	t.Helper()
	at := time.Date(2026, 11, 7, 18, 0, 0, 0, time.UTC)
	digest := "sha256:" + strings.Repeat("a", 64)
	ids := map[string]string{}
	for i, kind := range []string{"filesystem", "container_image"} {
		body := fmt.Sprintf(`{"SchemaVersion":2,"ArtifactName":%q,"ArtifactType":%q,
			"Metadata":{"ImageID":%q},
			"Results":[{"Target":"package-lock.json","Class":"lang-pkgs","Type":"npm",
			"Vulnerabilities":[{"VulnerabilityID":"CVE-2099-0001","PkgName":"synthetic-package","InstalledVersion":"1.0.0","Severity":"HIGH"}]}]}`, digest, kind, digest)
		id := fmt.Sprintf("00000000-0000-8000-8000-%012d", i+1)
		items, err := adapter.ParseTrivyJSON(strings.NewReader(body), adapter.TrivyOptions{Scope: "example", RunID: id, ObservedAt: at})
		if err != nil {
			t.Fatal(err)
		}
		run := model.IngestRun{
			ID: id, Connector: "trivy", Scope: "example",
			StartedAt: at, FinishedAt: &at, Result: "success", Coverage: "partial",
			Cursor: fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(body))),
		}
		if _, err := db.ImportSecurityFindings(t.Context(), run, items); err != nil {
			t.Fatal(err)
		}
		ids[kind] = items[0].Asset.ID
	}
	return ids
}

func TestSavedSearchDistinguishesTrivyAssetsWithSameNativeID(t *testing.T) {
	s, db := newFindingsAPITestServer(t)
	ids := sameNativeAssets(t, db)
	f, h := privateFixture(t, s, searchDB(t), "reader")
	item := privatePost(t, h, f, privateForm("初動確認", "view=cve"), http.StatusOK)
	for mode, body := range map[string]string{
		"temporary": savedResults(t, s, "view=list", http.StatusOK),
		"private":   privateRun(t, h, f, item, 0, http.StatusOK),
	} {
		for kind, id := range ids {
			want := `href="/assets/` + id + `">sha256:` + strings.Repeat("a", 64) + `<span class="assistive">　種別 ` + kind + `</span></a>`
			if !strings.Contains(body, want) {
				t.Errorf("%s: missing asset link with type %s for %s", mode, kind, id)
			}
		}
	}
}
