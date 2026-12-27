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
		{Asset: model.Asset{ID: "asset-a", Type: "function", NativeID: "web", Provider: "aws", Account: "alpha", Region: "east"}, Findings: 1},
		{Asset: model.Asset{ID: "asset-b", Type: "function", NativeID: "web", Provider: "aws", Account: "beta", Region: "east"}, Findings: 1},
		{Asset: model.Asset{ID: "asset-c"}},
		{Asset: model.Asset{ID: "asset-d", Type: "function", NativeID: "web", Provider: "aws", Account: "alpha", Region: "west"}, Findings: 1},
		{Asset: model.Asset{ID: "asset-e", Type: "role", NativeID: "web", Provider: "aws", Account: "alpha", Region: "west"}, Findings: 1},
		{Asset: model.Asset{ID: "asset-f", Account: "a&b"}},
	}
	data := nativeAssetsPage{Title: "Assets", Query: store.ConsoleAssetQuery{Limit: 50}, Page: store.ConsoleAssetPage{Items: items, Total: len(items), Limit: 50}}
	w := httptest.NewRecorder()
	srv := &Server{}
	srv.renderNativeFindings(w, httptest.NewRequest(http.MethodGet, "/assets", nil), http.StatusOK, "assets.html", data)
	body := w.Body.String()
	for id, name := range map[string]string{
		"asset-a": `web<span class="assistive">　function　aws　alpha　east`,
		"asset-b": `web<span class="assistive">　function　aws　beta　east`,
		"asset-c": `不明<span class="assistive">　asset-c`,
		"asset-d": `web<span class="assistive">　function　aws　alpha　west`,
		"asset-e": `web<span class="assistive">　role　aws　alpha　west`,
		"asset-f": `不明<span class="assistive">　asset-f　a&amp;b`,
	} {
		want := `id="asset-link-` + id + `" href="/assets/` + id + `?assets_query=limit%3D50%26offset%3D0">` + name + `</span></a>`
		if !strings.Contains(body, want) {
			t.Errorf("missing asset detail link %s", want)
		}
	}
	for _, item := range items {
		if item.Findings == 0 {
			continue
		}
		context := `<span class="assistive">　web　` + item.Type + `　aws　` + item.Account + `　` + item.Region + `</span></a>`
		for _, action := range []string{`href="/findings?asset_id=` + item.ID + `">全 1 件`, `href="/assets/` + item.ID + `?assets_query=limit%3D50%26offset%3D0#asset-findings">案件ごとに環境を確認・入力`} {
			if !strings.Contains(body, action+context) {
				t.Errorf("missing action context for %s: %s", item.ID, action)
			}
		}
	}
	if !strings.Contains(body, `全 0 件<span class="assistive">　asset-c</span></a>`) {
		t.Error("missing asset ID fallback")
	}
}
