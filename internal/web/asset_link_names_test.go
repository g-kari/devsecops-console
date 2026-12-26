package web

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/g-kari/dependabot-alert-notice/internal/model"
	"github.com/g-kari/dependabot-alert-notice/internal/store"
)

func TestAssetActionLinkNames(t *testing.T) {
	items := []store.ConsoleAssetItem{
		{Asset: model.Asset{ID: "asset-a", NativeID: "web", Provider: "aws", Account: "alpha", Region: "east"}, Findings: 1},
		{Asset: model.Asset{ID: "asset-b", NativeID: "web", Provider: "aws", Account: "beta", Region: "east"}, Findings: 1},
		{Asset: model.Asset{ID: "asset-c"}},
	}
	data := nativeAssetsPage{Title: "Assets", Query: store.ConsoleAssetQuery{Limit: 50}, Page: store.ConsoleAssetPage{Items: items, Total: len(items), Limit: 50}}
	w := httptest.NewRecorder()
	srv := &Server{}
	srv.renderNativeFindings(w, httptest.NewRequest(http.MethodGet, "/assets", nil), http.StatusOK, "assets.html", data)
	body := w.Body.String()
	for _, item := range items[:2] {
		context := `<span class="assistive">　web　aws　` + item.Account + `　east</span></a>`
		for _, action := range []string{`href="/findings?asset_id=` + item.ID + `">全 1 件`, `#asset-findings">案件ごとに環境を確認・入力`} {
			if !strings.Contains(body, action+context) {
				t.Errorf("missing action context for %s: %s", item.ID, action)
			}
		}
	}
	if !strings.Contains(body, `全 0 件<span class="assistive">　asset-c</span></a>`) {
		t.Error("missing asset ID fallback")
	}
}
