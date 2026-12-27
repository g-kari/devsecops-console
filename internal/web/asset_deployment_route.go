package web

import (
	"context"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/model"
)

const (
	assetDeploymentViewLimit  = 20
	assetDeploymentViewMaxAge = 24 * time.Hour
)

type assetDeploymentEvidenceListView struct {
	Views      []nativeAssetDeploymentEvidenceView
	Incomplete bool
}

// Read only explicitly configured destinations for this already authorized
// asset. Do not infer a binding from a finding, its environment or a URL.
// Scope and age are display criteria, not instructions to collect or deploy.
func (s *Server) readAssetDeploymentEvidence(ctx context.Context, assetID string) assetDeploymentEvidenceListView {
	// Share one bounded budget across all configured destinations.
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	page, err := s.store.ListCloudflareDeploymentBindings(ctx, assetID, assetDeploymentViewLimit)
	if err != nil {
		return assetDeploymentEvidenceListView{Views: []nativeAssetDeploymentEvidenceView{unavailableNativeAssetDeploymentEvidenceView()}}
	}
	out := assetDeploymentEvidenceListView{Incomplete: !page.Complete}
	now := s.consoleTime()
	for _, binding := range page.Bindings {
		id := binding.Identity
		if id.AssetID != assetID {
			out.Views = append(out.Views, unavailableNativeAssetDeploymentEvidenceView())
			continue
		}
		if !binding.Enabled {
			out.Views = append(out.Views, nativeAssetDeploymentEvidenceView{
				HasBinding: true, Repository: id.Repository, Environment: id.Environment, Provider: id.Provider, Account: id.Account, Target: id.Target,
				ConfiguredAt: nativeFindingTime(binding.ConfiguredAt), StateLabel: "無効", StateClass: "badge-pending", StateExplanation: "配備先は設定されていますが無効です。保存済み観測を現在の配備版とは扱いません。",
			})
			continue
		}
		if binding.ConfiguredAt.After(now) {
			out.Views = append(out.Views, unavailableNativeAssetDeploymentEvidenceView())
			continue
		}
		projection, readErr := s.store.QueryConfiguredCloudflareDeploymentObservation(ctx, binding, now, assetDeploymentViewMaxAge)
		if readErr != nil {
			out.Views = append(out.Views, unavailableNativeAssetDeploymentEvidenceView())
			continue
		}
		view, viewErr := buildNativeAssetDeploymentEvidenceView(assetID, id, true, &projection, now, assetDeploymentViewMaxAge)
		if viewErr != nil {
			view = unavailableNativeAssetDeploymentEvidenceView()
		} else {
			view.ConfiguredAt = nativeFindingTime(binding.ConfiguredAt)
			// A retained observation from before a configuration revision is
			// historical, even when its age would otherwise be fresh.
			if projection.LatestFetch != nil && projection.LatestFetch.FinishedAt.Before(binding.ConfiguredAt) {
				view.StateLabel, view.StateClass = "設定変更後未取得", "badge-pending"
				view.StateExplanation = "最新の取得は現在の設定より前です。設定変更後の配備版は未確認です。"
			}
			if projection.LastSuccessful != nil && projection.LastSuccessful.ObservedAt.Before(binding.ConfiguredAt) && view.Snapshot != nil {
				view.Snapshot.Historical = true
				view.Snapshot.Label = "設定変更前の成功観測"
			}
		}
		out.Views = append(out.Views, view)
	}
	if len(out.Views) == 0 && page.Complete {
		view, viewErr := buildNativeAssetDeploymentEvidenceView(assetID, model.DeploymentIdentity{AssetID: assetID}, false, nil, now, assetDeploymentViewMaxAge)
		if viewErr != nil {
			view = unavailableNativeAssetDeploymentEvidenceView()
		}
		out.Views = append(out.Views, view)
	}
	return out
}
