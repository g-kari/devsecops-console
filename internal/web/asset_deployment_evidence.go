package web

import (
	"errors"
	"fmt"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/model"
)

// nativeAssetDeploymentEvidenceView is presentation only. Provider, release
// and version metadata remain plain text so html/template can escape them.
type nativeAssetDeploymentEvidenceView struct {
	StateLabel, StateClass, StateExplanation           string
	HasBinding                                         bool
	Repository, Environment, Provider, Account, Target string
	ConfiguredAt, LatestFetchAt, FailureLabel          string
	LatestFetchStale                                   bool
	Snapshot                                           *nativeAssetDeploymentSnapshotView
	Release                                            *nativeAssetDeploymentReleaseView
}

type nativeAssetDeploymentSnapshotView struct {
	Label, DeploymentID, DeployedAt, ObservedAt, EvidenceID string
	Historical, Stale                                       bool
	Versions                                                []nativeAssetDeploymentVersionView
	Comparison                                              *nativeAssetDeploymentComparisonView
}

type nativeAssetDeploymentVersionView struct {
	VersionID, Allocation, SHA, EvidenceID, EvidenceAt string
	ZeroAllocation                                     bool
}

type nativeAssetDeploymentReleaseView struct {
	Tag, SHA, PublishedAt, ObservedAt, EvidenceID string
}

type nativeAssetDeploymentComparisonView struct {
	Label, Matching, Other, Unknown string
}

func unavailableNativeAssetDeploymentEvidenceView() nativeAssetDeploymentEvidenceView {
	return nativeAssetDeploymentEvidenceView{
		StateLabel:       "観測を表示できません",
		StateClass:       "badge-error",
		StateExplanation: "配備版の保存済み情報を確認できませんでした。未取得や配備なしとは判定できません。",
	}
}

func unconfiguredNativeAssetDeploymentEvidenceView() nativeAssetDeploymentEvidenceView {
	return nativeAssetDeploymentEvidenceView{
		StateLabel:       "配備先未設定",
		StateClass:       "badge-pending",
		StateExplanation: "この資産の配備観測先は設定されていません。現在の配備版は未確認です。",
	}
}

// buildNativeAssetDeploymentEvidenceView consumes the exact trusted binding and
// a read result, never a URL query or inferred repository/target. The caller is
// responsible for access checks and resolving the configured binding. For a
// configured target, nil is not a successful read (including a missing row).
// Explicit absence of a binding may be represented by configured=false and
// an asset-only identity. Release observations, if any, must be supplied by
// trusted upstream independently of deployment metadata. Reprojection validates
// scope, rechecks time-based freshness, and derives comparison from evidence.
func buildNativeAssetDeploymentEvidenceView(assetID string, id model.DeploymentIdentity, configured bool, observed *model.DeploymentProjection, now time.Time, maxAge time.Duration) (nativeAssetDeploymentEvidenceView, error) {
	unavailable := unavailableNativeAssetDeploymentEvidenceView()
	if assetID == "" || id.AssetID != assetID || now.IsZero() || maxAge <= 0 {
		return unavailable, errors.New("asset deployment view: invalid scope or freshness window")
	}
	if observed == nil {
		if configured {
			return unavailable, errors.New("asset deployment view: read unavailable")
		}
		return unconfiguredNativeAssetDeploymentEvidenceView(), nil
	}
	if observed.LastSuccessful != nil && len(observed.LastSuccessful.Versions) > 256 {
		return unavailable, errors.New("asset deployment view: too many observed versions")
	}
	p, err := model.ProjectDeployment(id, configured, observed.LastSuccessful, observed.LatestFetch, observed.LatestRelease, now, maxAge)
	if err != nil {
		return unavailable, fmt.Errorf("asset deployment view: %w", err)
	}
	// Only successful observations may transition between current and stale
	// with time or a change in the freshness window. Other discrepancies are
	// malformed; never silently turn a failed/unknown read into a fresh badge.
	freshnessTransition := (p.State == model.DeploymentStateStale && observed.State == model.DeploymentStateValid) ||
		(p.State == model.DeploymentStateValid && observed.State == model.DeploymentStateStale)
	if p.State != observed.State && !freshnessTransition {
		return unavailable, errors.New("asset deployment view: inconsistent read outcome")
	}

	v := nativeAssetDeploymentEvidenceView{
		HasBinding: configured,
		Repository: id.Repository, Environment: id.Environment,
		Provider: id.Provider, Account: id.Account, Target: id.Target,
	}
	switch p.State {
	case model.DeploymentStateUnconfigured:
		v = unconfiguredNativeAssetDeploymentEvidenceView()
	case model.DeploymentStateMissing:
		v.StateLabel, v.StateClass = "未取得", "badge-pending"
		v.StateExplanation = "配備先は設定済みですが、取得結果はまだ保存されていません。"
	case model.DeploymentStateEmpty:
		v.StateLabel, v.StateClass = "取得成功（空）", "badge-info"
		v.StateExplanation = "最新の取得に成功しましたが、結果が空のため配備版は確認できません。"
	case model.DeploymentStateFailed:
		v.StateLabel, v.StateClass = "取得失敗", "badge-error"
		v.StateExplanation = "最新の取得に失敗しました。過去の記録を現在の配備版とは扱いません。"
	case model.DeploymentStateStale:
		v.StateLabel, v.StateClass = "観測期限切れ", "badge-warn"
		v.StateExplanation = "最後の成功観測が鮮度の基準を超えています。現在の配備版は未確認です。"
	case model.DeploymentStateValid:
		v.StateLabel, v.StateClass = "観測あり（最新）", "badge-info"
		v.StateExplanation = "設定済み配備先の最新の保存観測です。実際のアクセス状況を測定したものではありません。"
	default:
		return unavailable, errors.New("asset deployment view: unknown observation state")
	}

	if f := p.LatestFetch; f != nil {
		v.LatestFetchAt = nativeFindingTime(f.FinishedAt)
		v.LatestFetchStale = p.LatestFetchStale
		if f.Result == model.DeploymentFetchFailed {
			v.FailureLabel = deploymentFailureLabel(f.FailureKind)
		}
	}
	if r := p.LatestRelease; r != nil {
		sha := r.SHA
		if sha == "" {
			sha = "未確認（タグ未解決）"
		}
		v.Release = &nativeAssetDeploymentReleaseView{
			Tag: r.Tag, SHA: sha, PublishedAt: nativeFindingTime(r.PublishedAt),
			ObservedAt: nativeFindingTime(r.ObservedAt), EvidenceID: r.EvidenceID,
		}
	}
	if s := p.LastSuccessful; s != nil {
		snapshot := &nativeAssetDeploymentSnapshotView{
			Label:        "最新の配備観測",
			DeploymentID: s.DeploymentID, EvidenceID: s.EvidenceID,
			DeployedAt: nativeFindingTime(s.DeployedAt), ObservedAt: nativeFindingTime(s.ObservedAt),
			Historical: p.State != model.DeploymentStateValid, Stale: p.LastSuccessStale,
			Versions: make([]nativeAssetDeploymentVersionView, 0, len(s.Versions)),
		}
		if snapshot.Historical {
			snapshot.Label = "過去の成功観測"
		}
		for _, version := range s.Versions {
			// ProjectDeployment validated allocations and evidence identities.
			points := *version.TrafficBasisPoints
			row := nativeAssetDeploymentVersionView{
				VersionID: version.VersionID, Allocation: formatDeploymentNormalAllocation(points),
				ZeroAllocation: points == 0, SHA: "未確認",
			}
			if e := version.CommitEvidence; e != nil {
				row.SHA, row.EvidenceID, row.EvidenceAt = e.SHA, e.EvidenceID, nativeFindingTime(e.ObservedAt)
			}
			snapshot.Versions = append(snapshot.Versions, row)
		}
		if c := p.LastSuccessReleaseComparison; c != nil {
			label := deploymentNormalComparisonLabel(c)
			snapshot.Comparison = &nativeAssetDeploymentComparisonView{
				Label: label, Matching: formatDeploymentNormalAllocation(c.MatchingBasisPoints),
				Other:   formatDeploymentNormalAllocation(c.OtherBasisPoints),
				Unknown: formatDeploymentNormalAllocation(c.UnknownBasisPoints),
			}
		}
		v.Snapshot = snapshot
	}
	return v, nil
}

func formatDeploymentNormalAllocation(points int) string {
	if points%100 == 0 {
		return fmt.Sprintf("%d%%", points/100)
	}
	return fmt.Sprintf("%d.%02d%%", points/100, points%100)
}

func deploymentFailureLabel(kind model.DeploymentFailureKind) string {
	switch kind {
	case model.DeploymentFailurePermission:
		return "アクセス権限"
	case model.DeploymentFailureRateLimited:
		return "取得頻度の制限"
	case model.DeploymentFailureTimeout:
		return "タイムアウト"
	case model.DeploymentFailureOther:
		return "その他"
	default:
		return "未確認"
	}
}

func deploymentNormalComparisonLabel(c *model.DeploymentReleaseComparison) string {
	switch c.State {
	case model.DeploymentReleaseMatchAll:
		return "すべて一致"
	case model.DeploymentReleaseMatchSome:
		return "一部一致"
	case model.DeploymentReleaseMatchNone:
		return "一致なし"
	case model.DeploymentReleaseMatchUnknown:
		if c.UnknownBasisPoints == 10000 {
			return "通常配分の SHA がすべて未確認"
		}
		return "一部の SHA が未確認"
	default:
		return "未確認"
	}
}
