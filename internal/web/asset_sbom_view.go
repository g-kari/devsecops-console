package web

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"

	"github.com/g-kari/dependabot-alert-notice/internal/adapter"
	"github.com/g-kari/dependabot-alert-notice/internal/model"
	"github.com/g-kari/dependabot-alert-notice/internal/store"
)

type assetSBOMView struct {
	Visible                                  bool
	Binding                                  string
	InventoryStatus, FeedStatus              string
	Components, EmbeddedMatches, FeedMatches string
}

func assetSBOMSummary(ctx context.Context, selectedID string, asset model.Asset, query func(context.Context, adapter.SBOMTarget) (store.SBOMCurrent, error)) assetSBOMView {
	// Other asset identities have no proven SBOM distribution binding. Do not
	// infer a candidate scope or imply absence of an inventory.
	if asset.Type != "distribution" || asset.Provider != "cyclonedx" {
		return assetSBOMView{}
	}
	view := assetSBOMView{Visible: true, Binding: "SBOM配備紐付け未確認", InventoryStatus: "未確認", FeedStatus: "未確認", Components: "未確認", EmbeddedMatches: "未確認", FeedMatches: "未確認"}
	target, ok := assetSBOMTarget(selectedID, asset)
	if !ok {
		return view
	}
	view.Binding = "保存された配布識別子と一致"
	state, err := query(ctx, target)
	if err != nil {
		// The UI and logs do not expose source documents or raw error details.
		slog.WarnContext(ctx, "Saved SBOM current state read failed")
		view.InventoryStatus = "取得失敗"
		view.FeedStatus = "取得失敗"
		return view
	}
	view.InventoryStatus = assetSBOMStatus(state.InventoryStatus)
	view.FeedStatus = assetSBOMStatus(state.FeedStatus)
	if state.InventoryStatus == "complete" && state.Components == nil {
		view.InventoryStatus = "未確認"
	}
	if state.InventoryStatus == "complete" && state.Components != nil {
		count := len(state.Components)
		view.Components = assetSBOMCount(&count)
		view.EmbeddedMatches = assetSBOMCount(state.EmbeddedMatches)
		if state.FeedStatus == "complete" {
			view.FeedMatches = assetSBOMCount(state.FeedMatches)
		}
	}
	return view
}

func assetSBOMTarget(selectedID string, asset model.Asset) (adapter.SBOMTarget, bool) {
	// The importer stores canonical JSON and its deterministic distribution
	// identity. Strict re-encoding rejects unknown/duplicate keys, alternate
	// spellings, trailing data, and anything never emitted by the importer.
	if len(asset.NativeID) > 4096 || selectedID != asset.ID || asset.Type != "distribution" || asset.Provider != "cyclonedx" {
		return adapter.SBOMTarget{}, false
	}
	var target adapter.SBOMTarget
	if err := json.Unmarshal([]byte(asset.NativeID), &target); err != nil {
		return adapter.SBOMTarget{}, false
	}
	scope, err := target.Scope()
	if err != nil || scope != selectedID {
		return adapter.SBOMTarget{}, false
	}
	expected, err := target.DistributionAsset()
	if err != nil || expected.ID != asset.ID || expected.Type != asset.Type ||
		expected.Provider != asset.Provider || expected.Account != asset.Account || expected.NativeID != asset.NativeID {
		return adapter.SBOMTarget{}, false
	}
	return target, true
}

func assetSBOMStatus(status string) string {
	switch status {
	case "complete":
		return "完全な報告"
	case "partial":
		return "部分報告"
	case "missing":
		return "欠落"
	case "failed":
		return "取込失敗"
	default:
		return "未確認"
	}
}

func assetSBOMCount(n *int) string {
	if n == nil || *n < 0 {
		return "未確認"
	}
	return fmt.Sprintf("%d 件", *n)
}
