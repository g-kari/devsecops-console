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

func TestSavedDeploymentLinksIdentifyTrivyAssetType(t *testing.T) {
	s, db := newFindingsAPITestServer(t)
	ids := sameNativeAssets(t, db)
	page, err := db.QueryFindingsPage(t.Context(), store.FindingQuery{Limit: 2})
	if err != nil || page.Total != 2 || len(page.Items) != 2 {
		t.Fatalf("expected two Trivy findings, got %d: %v", page.Total, err)
	}
	f, h := privateFixture(t, s, searchDB(t), "reader")
	item := privatePost(t, h, f, privateForm("初動確認", "view=cve"), http.StatusOK)
	for _, action := range []string{"環境を入力", "編集・追加"} {
		if action == "編集・追加" {
			for _, row := range page.Items {
				if err := db.SaveFindingContext(t.Context(), store.FindingContext{FindingID: row.ID, Environment: "prod"}); err != nil {
					t.Fatal(err)
				}
			}
		}
		for mode, body := range map[string]string{
			"temporary": savedResults(t, s, "view=list", http.StatusOK),
			"private":   privateRun(t, h, f, item, 0, http.StatusOK),
		} {
			for _, row := range page.Items {
				if ids[row.AssetType] != row.AssetID {
					t.Fatalf("unexpected asset for %s: %s", row.AssetType, row.AssetID)
				}
				_, rest, found := strings.Cut(body, `href="/settings/finding-context/`+row.ID+`">`)
				link, _, closed := strings.Cut(rest, "</a>")
				if !found || !closed || !strings.Contains(link, action) || !strings.Contains(link, `<span class="assistive">　種別 `+row.AssetType+"</span>") {
					t.Errorf("%s: expected %s and type %s on deployment link for %s, got %q", mode, action, row.AssetType, row.ID, link)
				}
			}
		}
	}
}

func TestSavedTrivyDetailAndRecordIdentifyAssetType(t *testing.T) {
	s, db := newFindingsAPITestServer(t)
	ids := sameNativeAssets(t, db)
	page, err := db.QueryFindingsPage(t.Context(), store.FindingQuery{Limit: 2})
	if err != nil || len(page.Items) != 2 {
		t.Fatalf("expected two Trivy findings, got %d: %v", len(page.Items), err)
	}
	f, h := privateFixture(t, s, searchDB(t), "reader")
	item := privatePost(t, h, f, privateForm("初動確認", "view=cve"), http.StatusOK)
	for mode, body := range map[string]string{
		"temporary": savedResults(t, s, "view=list", http.StatusOK),
		"private":   privateRun(t, h, f, item, 0, http.StatusOK),
	} {
		for _, row := range page.Items {
			_, rest, found := strings.Cut(body, `href="/findings/`+row.ID+`"`)
			article, _, closed := strings.Cut(rest, "</article>")
			link, after, linked := strings.Cut(article, "</a>")
			_, record, opened := strings.Cut(after, "<summary>")
			summary, states, ended := strings.Cut(record, "</summary>")
			if !found || !closed || !linked || !opened || !ended || !strings.Contains(states, "<dd>"+row.ID+"</dd>") || !strings.Contains(states, "<dd>"+ids[row.AssetType]+"</dd>") {
				t.Fatalf("%s: missing detail or record for %s", mode, row.ID)
			}
			label := `<span class="finding-reference" aria-hidden="true">trivy · ` + row.AssetType + "</span>"
			if strings.Count(link, label) != 1 {
				t.Errorf("%s: detail for %s should show %s once outside its accessible name", mode, row.ID, row.AssetType)
			}
			want := `<span class="assistive">　種別 ` + row.AssetType + "</span>"
			for control, markup := range map[string]string{"detail": link, "summary": summary} {
				if strings.Count(markup, want) != 1 {
					t.Errorf("%s: %s for %s should identify %s once", mode, control, row.ID, row.AssetType)
				}
			}
		}
	}
}
