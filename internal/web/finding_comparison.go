package web

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"

	"github.com/g-kari/dependabot-alert-notice/internal/findingpreview"
	"github.com/g-kari/dependabot-alert-notice/internal/findingpreviewwire"
)

type comparisonChoice struct{ Value, Label string }

type comparisonAxis struct {
	Key, Label string
	Choices    []comparisonChoice
	Selected   comparisonChoice
}

// The form and the allowlist share one vocabulary. The wire decoder checks
// the entire resulting snapshot independently, including times and bindings.
func comparisonAxes() []comparisonAxis {
	return []comparisonAxis{
		{Key: "exposure", Label: "公開範囲", Choices: []comparisonChoice{
			{"internet", "インターネット"}, {"partner", "取引先"}, {"internal", "内部"}, {"isolated", "隔離"}}},
		{Key: "criticality", Label: "業務重要度", Choices: []comparisonChoice{
			{"critical", "最重要"}, {"high", "高"}, {"standard", "標準"}, {"low", "低"}}},
		{Key: "applicability", Label: "適用性", Choices: []comparisonChoice{
			{"affected", "影響あり"}, {"not_affected", "影響なし"}}},
		{Key: "reachability", Label: "到達性", Choices: []comparisonChoice{
			{"reachable", "到達可能"}, {"unreachable", "到達不可"}}},
	}
}

type findingComparison struct {
	Result                    findingpreview.Result
	Snapshot, Schema, Version string
	Observed, Expires         string
	Expired                   bool
	LowerDelta, UpperDelta    int
}

// Pin the entire baseline (including its evaluation clock and enrichment)
// before interpreting any assumptions. Never retry with a newer baseline.
func (p *findingPreviewPage) applyComparison(q url.Values) int {
	if p.Result.ScoreResult == nil || q.Get("compare") != p.Digest ||
		q.Get("finding_id") != p.ID || q.Get("asset_id") != p.Result.AssetID || q.Get("cve") != p.Result.CVE {
		p.Message = "対象または基準の入力が一致しません。現在の記録で試算し直してください。"
		p.Result = nil
		return http.StatusConflict
	}
	comparison, err := p.compare(q)
	if err != nil {
		p.Message = "変更する仮定を選んでください。適用性か到達性を変える場合だけ、観測日時と失効日時の両方が必要です。"
		return http.StatusBadRequest
	}
	p.Comparison = comparison
	return http.StatusOK
}

func (p *findingPreviewPage) compare(q url.Values) (*findingComparison, error) {
	changed := false
	for i := range p.Axes {
		axis := &p.Axes[i]
		if q.Get(axis.Key) == "unknown" {
			continue
		}
		for _, option := range axis.Choices {
			if q.Get(axis.Key) == option.Value {
				axis.Selected = option
				changed = true
				break
			}
		}
		if axis.Selected.Value == "" {
			return nil, errors.New("invalid assumption")
		}
	}
	withAssessment := q.Get("applicability") != "unknown" || q.Get("reachability") != "unknown"
	if !changed || (!withAssessment && (q.Get("observed_at") != "" || q.Get("expires_at") != "")) {
		return nil, errors.New("missing assumption or unbound timestamps")
	}
	var base map[string]json.RawMessage
	if err := json.Unmarshal([]byte(p.Snapshot), &base); err != nil {
		return nil, fmt.Errorf("decode preview baseline: %w", err)
	}
	input := make(map[string]any, len(base)+3)
	for key, value := range base {
		input[key] = value
	}
	// These identifiers exist only in the replay input. Repo is the wire
	// contract's opaque equality key, not an inferred repository name.
	profileID, repo := "hypothesis:"+p.ID, "asset:"+p.Result.AssetID
	input["binding"] = map[string]string{
		"finding_id": q.Get("finding_id"), "asset_id": q.Get("asset_id"), "cve": q.Get("cve"),
		"profile_id": profileID, "repo": repo,
	}
	input["profile"] = map[string]any{
		"id": profileID, "repo": repo, "exposure": q.Get("exposure"), "business_criticality": q.Get("criticality"),
		"authentication": "unknown", "environment": "unknown", "data_classification": "unknown",
		"integrity_impact": "unknown", "privilege_scope": "unknown", "max_outage_minutes": 0,
	}
	d := &findingComparison{Schema: "profile", Version: findingpreviewwire.ProfileSchemaVersion}
	decode := findingpreviewwire.DecodeProfile
	if withAssessment {
		d.Schema, d.Version = "assessment", findingpreviewwire.AssessmentSchemaVersion
		d.Observed, d.Expires = q.Get("observed_at"), q.Get("expires_at")
		input["assessment"] = map[string]any{
			"profile_id": profileID, "repo": repo, "advisory_key": "cve:" + q.Get("cve"),
			"applicability": q.Get("applicability"), "reachability": q.Get("reachability"),
			"evidence": map[string]string{"id": "hypothesis:" + p.Digest, "source": "what-if",
				"observed_at": d.Observed, "expires_at": d.Expires},
		}
		decode = findingpreviewwire.DecodeAssessment
	}
	input["schema_version"] = d.Version
	data, err := json.Marshal(input)
	if err != nil {
		return nil, fmt.Errorf("encode comparison snapshot: %w", err)
	}
	result, err := decode(data)
	if err != nil {
		return nil, fmt.Errorf("evaluate comparison: %w", err)
	}
	if !result.PreviewOnly || result.ScoreResult == nil || !result.AsOf.Equal(p.Result.AsOf) ||
		result.FindingID != p.ID || result.AssetID != p.Result.AssetID || result.CVE != p.Result.CVE {
		return nil, errors.New("comparison scope mismatch")
	}
	d.Result, d.Snapshot = result, string(data)
	d.LowerDelta = result.ScoreResult.Lower - p.Result.ScoreResult.Lower
	d.UpperDelta = result.ScoreResult.Upper - p.Result.ScoreResult.Upper
	if withAssessment {
		d.Expired = !result.AsOf.Before(result.InputSnapshot.Assessment.Evidence[0].ExpiresAt)
	}
	return d, nil
}
