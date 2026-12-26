package web

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/adapter"
	"github.com/g-kari/dependabot-alert-notice/internal/model"
	"github.com/g-kari/dependabot-alert-notice/internal/store"
	"github.com/g-kari/dependabot-alert-notice/internal/webauth"
)

func TestAssetSBOMSavedInventoryAndAdvisories(t *testing.T) {
	srv, db := newFindingsAPITestServer(t)
	target := adapter.SBOMTarget{Asset: "payments", Build: "007", Artifact: "sha256:" + strings.Repeat("a", 64)}
	asset, err := target.DistributionAsset()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile("../adapter/testdata/sbom.json")
	if err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 12, 1, 1, 0, 0, 0, time.UTC)
	req := adapter.SBOMRequest{Target: target, Kind: "sbom", Status: "complete", ObservedAt: at}
	if _, err = db.ImportSBOM(t.Context(), req, raw); err != nil {
		t.Fatal(err)
	}
	path := "/assets/" + asset.ID
	before := nativeSnapshot(t, db)
	body := nativeConsoleRequest(t, srv, http.MethodGet, path, 200)
	for _, want := range []string{"保存済み SBOM と照合", "<dt>構成部品数</dt><dd>1 件</dd>", "<dt>文書内の照合候補</dt><dd>1 件</dd>", "<dt>別途フィードの照合候補</dt><dd>未確認</dd>", "実際の配備や影響を示す証拠ではありません"} {
		if !strings.Contains(body, want) {
			t.Errorf("missing %q", want)
		}
	}
	if nativeSnapshot(t, db) != before {
		t.Fatal("GET changed saved records")
	}
	nativeConsoleRequest(t, srv, http.MethodHead, path, http.StatusOK)
	req.Kind = "feed"
	req.ObservedAt = at.Add(time.Hour)
	feed := []byte(`{"source":"fixture-db","version":1,"timestamp":"2026-12-01T00:00:00Z","entries":[]}`)
	if _, err = db.ImportSBOM(t.Context(), req, feed); err != nil {
		t.Fatal(err)
	}
	body = nativeConsoleRequest(t, srv, http.MethodGet, path, 200)
	if !strings.Contains(body, "<dt>別途フィードの照合候補</dt><dd>0 件</dd>") {
		t.Fatal("explicit zero missing")
	}
	req.Kind = "sbom"
	req.Status = "missing"
	req.ObservedAt = at.Add(2 * time.Hour)
	if _, err = db.ImportSBOM(t.Context(), req, nil); err != nil {
		t.Fatal(err)
	}
	body = nativeConsoleRequest(t, srv, http.MethodGet, path, 200)
	for _, want := range []string{"<dt>構成部品数</dt><dd>未確認</dd>", "<dt>文書内の照合候補</dt><dd>未確認</dd>", "<dt>別途フィードの照合候補</dt><dd>未確認</dd>", "<dt>文書の取込状態</dt><dd>欠落</dd>"} {
		if !strings.Contains(body, want) {
			t.Errorf("after missing: missing %q", want)
		}
	}
	if !strings.Contains(body, "この Asset の共通 Findings") {
		t.Fatal("findings removed")
	}
}

func TestAssetSBOMBindingRejectsOtherScopesAndUntrustedIdentities(t *testing.T) {
	target := adapter.SBOMTarget{Asset: "payments", Build: "007", Artifact: "sha256:" + strings.Repeat("a", 64)}
	base, err := target.DistributionAsset()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name     string
		edit     func(*model.Asset)
		selected string
		visible  bool
	}{
		{"noncanonical whitespace", func(a *model.Asset) { a.NativeID = " " + a.NativeID }, base.ID, true},
		{"unknown member", func(a *model.Asset) { a.NativeID = strings.TrimSuffix(a.NativeID, "}") + `,"unknown":"value"}` }, base.ID, true},
		{"duplicate member", func(a *model.Asset) { a.NativeID = strings.TrimSuffix(a.NativeID, "}") + `,"build":"007"}` }, base.ID, true},
		{"trailing object", func(a *model.Asset) { a.NativeID += "{}" }, base.ID, true},
		{"malformed", func(a *model.Asset) { a.NativeID = "{" }, base.ID, true},
		{"oversize", func(a *model.Asset) { a.NativeID = strings.Repeat("x", 4097) }, base.ID, true},
		{"different account", func(a *model.Asset) { a.Account = "other" }, base.ID, true},
		{"different build", func(a *model.Asset) { a.NativeID = strings.Replace(a.NativeID, "007", "008", 1) }, base.ID, true},
		{"different digest", func(a *model.Asset) {
			a.NativeID = strings.Replace(a.NativeID, strings.Repeat("a", 64), strings.Repeat("b", 64), 1)
		}, base.ID, true},
		{"wrong stored id", func(a *model.Asset) { a.ID = "other" }, base.ID, true},
		{"wrong selected id", func(a *model.Asset) {}, "other", true},
		{"other provider", func(a *model.Asset) { a.Provider = "github" }, base.ID, false},
		{"other type", func(a *model.Asset) { a.Type = "repository" }, base.ID, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := base
			tc.edit(&a)
			view := assetSBOMSummary(t.Context(), tc.selected, a, func(context.Context, adapter.SBOMTarget) (store.SBOMCurrent, error) {
				t.Fatal("invalid binding queried")
				return store.SBOMCurrent{}, nil
			})
			if view.Visible != tc.visible || (view.Visible && (view.Binding != "SBOM配備紐付け未確認" || view.Components != "未確認")) {
				t.Fatalf("unexpected view %+v", view)
			}
		})
	}
	calls := 0
	errView := assetSBOMSummary(t.Context(), base.ID, base, func(_ context.Context, got adapter.SBOMTarget) (store.SBOMCurrent, error) {
		calls++
		if got != target {
			t.Fatal("wrong selected distribution")
		}
		return store.SBOMCurrent{}, errors.New("synthetic-private-error")
	})
	if calls != 1 || errView.InventoryStatus != "取得失敗" || errView.FeedStatus != "取得失敗" || errView.Components != "未確認" {
		t.Fatalf("unknown error state: %+v", errView)
	}
}

func TestAssetSBOMMetadataNeverConflatesMissingWithZero(t *testing.T) {
	target := adapter.SBOMTarget{Asset: "payments", Build: "007", Artifact: "sha256:" + strings.Repeat("a", 64)}
	asset, err := target.DistributionAsset()
	if err != nil {
		t.Fatal(err)
	}
	zero := 0
	neg := -1
	for _, tc := range []struct {
		name                                           string
		current                                        store.SBOMCurrent
		inventory, feed, components, embedded, matches string
	}{
		{"unknown", store.SBOMCurrent{InventoryStatus: "future", FeedStatus: "validated"}, "未確認", "未確認", "未確認", "未確認", "未確認"},
		{"partial", store.SBOMCurrent{InventoryStatus: "partial", FeedStatus: "complete", Components: []adapter.SBOMComponent{}, EmbeddedMatches: &zero, FeedMatches: &zero}, "部分報告", "完全な報告", "未確認", "未確認", "未確認"},
		{"nil membership", store.SBOMCurrent{InventoryStatus: "complete", FeedStatus: "complete", EmbeddedMatches: &zero, FeedMatches: &zero}, "未確認", "完全な報告", "未確認", "未確認", "未確認"},
		{"explicit zero", store.SBOMCurrent{InventoryStatus: "complete", FeedStatus: "complete", Components: []adapter.SBOMComponent{}, EmbeddedMatches: &zero, FeedMatches: &zero}, "完全な報告", "完全な報告", "0 件", "0 件", "0 件"},
		{"optional advisories", store.SBOMCurrent{InventoryStatus: "complete", FeedStatus: "failed", Components: []adapter.SBOMComponent{}, FeedMatches: &zero}, "完全な報告", "取込失敗", "0 件", "未確認", "未確認"},
		{"invalid counts", store.SBOMCurrent{InventoryStatus: "complete", FeedStatus: "complete", Components: []adapter.SBOMComponent{}, EmbeddedMatches: &neg, FeedMatches: &neg}, "完全な報告", "完全な報告", "0 件", "未確認", "未確認"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			view := assetSBOMSummary(t.Context(), asset.ID, asset, func(context.Context, adapter.SBOMTarget) (store.SBOMCurrent, error) { return tc.current, nil })
			if view.InventoryStatus != tc.inventory || view.FeedStatus != tc.feed || view.Components != tc.components || view.EmbeddedMatches != tc.embedded || view.FeedMatches != tc.matches {
				t.Fatalf("unexpected view: %+v", view)
			}
		})
	}
}

func TestAssetSBOMUsesExistingProtectedReadRoute(t *testing.T) {
	srv, db := newFindingsAPITestServer(t)
	target := adapter.SBOMTarget{Asset: "payments", Build: "007", Artifact: "sha256:" + strings.Repeat("a", 64)}
	asset, err := target.DistributionAsset()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile("../adapter/testdata/sbom.json")
	if err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 12, 1, 1, 0, 0, 0, time.UTC)
	if _, err = db.ImportSBOM(t.Context(), adapter.SBOMRequest{Target: target, Kind: "sbom", Status: "complete", ObservedAt: at}, raw); err != nil {
		t.Fatal(err)
	}
	before := nativeSnapshot(t, db)
	path := "/assets/" + asset.ID
	f := newAccessFixture(t, "console", webauth.Viewer)
	h := srv.protectedHandler(srv.routes(), f.gate)
	w := serveAccess(t, h, f.request(http.MethodGet, path, nil), 200)
	if !strings.Contains(w.Body.String(), "保存済み SBOM と照合") || w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatal("protected view lacks summary or existing headers")
	}
	w = serveAccess(t, h, f.request(http.MethodHead, path, nil), 200)
	if w.Body.Len() != 0 {
		t.Fatal("HEAD emitted body")
	}
	denied := httptest.NewRecorder()
	h.ServeHTTP(denied, httptest.NewRequest(http.MethodGet, testOrigin+path, nil))
	if denied.Code < 400 || strings.Contains(denied.Body.String(), "保存済み SBOM") {
		t.Fatal("unverified ingress disclosed summary")
	}
	denied = httptest.NewRecorder()
	h.ServeHTTP(denied, f.request(http.MethodPost, path, nil))
	if denied.Code < 400 || strings.Contains(denied.Body.String(), "保存済み SBOM") {
		t.Fatal("POST disclosed summary")
	}
	f.grant(t, "asset:"+asset.ID, webauth.Viewer)
	denied = httptest.NewRecorder()
	h.ServeHTTP(denied, f.request(http.MethodGet, path, nil))
	if denied.Code < 400 || strings.Contains(denied.Body.String(), "保存済み SBOM") {
		t.Fatal("asset-only grant bypassed existing console gate")
	}
	if nativeSnapshot(t, db) != before {
		t.Fatal("protected requests changed saved records")
	}
}
