package web

import (
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/adapter"
	"github.com/g-kari/dependabot-alert-notice/internal/model"
)

func assetAlertPair(t *testing.T, s *Server) map[string]string {
	t.Helper()
	at := time.Date(2026, 11, 8, 12, 0, 0, 0, time.UTC)
	ids := map[string]string{}
	for _, n := range []int{41, 42} {
		r := model.AlertRecord{
			Alert: model.Alert{
				Owner: "example", Repo: "multi", Number: n, State: "open",
				PackageName: "synthetic-package", ManifestPath: "/package.json", CVEID: "CVE-2099-0001",
				Severity: model.SeverityHigh, CreatedAt: at, UpdatedAt: at,
			},
			State: model.AlertStateApproved, EvalStatus: model.EvalStatusDone, NotifiedAt: at,
		}
		if _, err := s.store.SaveObservedWithError(t.Context(), &r); err != nil {
			t.Fatal(err)
		}
		v, err := adapter.NormalizeDependabot(r, "synthetic", at)
		if err != nil {
			t.Fatal(err)
		}
		ids[v.Finding.ID] = strconv.Itoa(n)
	}
	return ids
}

func TestAssetFindingLinksShowMatchingDependabotNumber(t *testing.T) {
	s, id, code := mixedAssetDetail(t)
	pairs := assetAlertPair(t, s)
	if len(pairs) != 2 {
		t.Fatal("expected two distinct Dependabot findings")
	}
	body := nativeConsoleRequest(t, s, http.MethodGet, "/assets/"+id, http.StatusOK)
	for fid, n := range pairs {
		_, tail, ok := strings.Cut(body, "<h3><a href=\"/findings/"+fid+"\">")
		link, _, closed := strings.Cut(tail, "</a>")
		visible := `<span class="finding-reference" aria-hidden="true">dependabot #` + n + "</span>"
		spoken := `<span class="assistive">　アラート ` + n + "</span>"
		if !ok || !closed || strings.Count(link, visible) != 1 || strings.Count(link, spoken) != 1 {
			t.Errorf("missing matching visible and spoken number %s for %s", n, fid)
		}
	}
	_, tail, ok := strings.Cut(body, "<h3><a href=\"/findings/"+code+"\">")
	link, _, _ := strings.Cut(tail, "</a>")
	if !ok || strings.Contains(link, "アラート") || strings.Contains(link, "dependabot") {
		t.Error("unexpected Code Scanning link")
	}
}

func TestAssetFindingLinksKeepTrivyType(t *testing.T) {
	s, db := newFindingsAPITestServer(t)
	for assetType, id := range sameNativeAssets(t, db) {
		body := nativeConsoleRequest(t, s, http.MethodGet, "/assets/"+id, http.StatusOK)
		if !strings.Contains(body, "trivy · "+assetType+"</span>") || strings.Contains(body, "dependabot #") {
			t.Errorf("expected Trivy type %q on asset %s", assetType, id)
		}
	}
}
