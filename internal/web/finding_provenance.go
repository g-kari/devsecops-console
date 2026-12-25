package web

import (
	"strings"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/model"
	"github.com/g-kari/dependabot-alert-notice/internal/store"
)

type findingProvenance struct {
	store.ActionEvidence
	Path, Notes, Difference, Comparison string
}

func (p *nativeFindingDetailPage) setProvenance(work store.FindingWorkDetail, at time.Time) {
	if work.Related.CVEID == "" {
		return
	}
	provenance := func(id string) *findingProvenance {
		e := work.Evidence[id]
		notes := observationNotes(e, e.Gaps(at))
		if e.SourceStatus != model.SourceStatusActive {
			notes = append(notes, "検出中の記録ではありません")
		}
		return &findingProvenance{ActionEvidence: e, Path: recordedActionPath(e), Notes: strings.Join(notes, " ／ ")}
	}
	p.Anchor = provenance(work.Related.AnchorID)
	for i := range p.Rows {
		row := &p.Rows[i]
		peer := provenance(row.ID)
		peer.Difference = actionDifferences(p.Anchor.ActionEvidence, peer.ActionEvidence)
		peer.Comparison = comparisonSummary(work.Comparisons[row.ID])
		row.Provenance = peer
	}
}

// Binding, status, time and coverage warnings appear on the individual
// records. Keep reasons about the pair separate from those observations.
func comparisonSummary(result model.FindingComparison) string {
	if result.Comparable {
		return "同じ対象の観測を照合できます。解消や配備状況は未確認です。"
	}
	var reasons []string
	for _, code := range result.Reasons {
		switch code {
		case "unsupported_source_pair":
			reasons = append(reasons, "Dependabot と Trivy の組み合わせではありません")
		case "asset_missing_or_different":
			reasons = append(reasons, "資産・環境が異なるか不明")
		case "package_missing_or_different":
			reasons = append(reasons, "パッケージが異なるか不明")
		case "installed_version_missing_or_different":
			reasons = append(reasons, "記録版が異なるか不明")
		case "package_location_missing_or_different":
			reasons = append(reasons, "パスの一致を確認できません")
		case "snapshot_missing_or_different":
			reasons = append(reasons, "共通のリビジョンを確認できません")
		}
	}
	if len(reasons) == 0 {
		return "比較不能　両方の観測記録と収集範囲を確認してください"
	}
	return "比較不能　" + strings.Join(reasons, " ／ ")
}
