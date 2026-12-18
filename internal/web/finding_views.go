package web

import (
	"fmt"
	"net/url"

	"github.com/g-kari/dependabot-alert-notice/internal/model"
	"github.com/g-kari/dependabot-alert-notice/internal/store"
	"github.com/g-kari/dependabot-alert-notice/internal/threat"
)

// The view affects the HTML projection only. In particular, a focus page
// fetches one row without replacing the user's normal page size.
type findingListState struct {
	store.FindingQuery
	View string
}

func parseFindingList(raw string) (findingListState, error) {
	values, err := parseFindingsAPIValues(raw, "q", "source", "severity", "source_status", "asset_id", "cve", "limit", "offset", "view")
	if err != nil {
		return findingListState{}, err
	}
	view := "list"
	if values.Has("view") {
		view = values.Get("view")
		switch view {
		case "list", "action", "asset", "environment", "cve", "focus", "owner", "due":
		default:
			return findingListState{}, fmt.Errorf("invalid findings view")
		}
		values.Del("view")
	}
	query, err := parseNativeFindingsQuery(values.Encode())
	if err != nil {
		return findingListState{}, err
	}
	if view == "owner" || view == "due" {
		query.CaseOrder = view
	}
	return findingListState{FindingQuery: query, View: view}, nil
}

func (s findingListState) values() url.Values {
	values := nativeFindingQueryValues(s.FindingQuery)
	if s.View != "list" {
		values.Set("view", s.View)
	}
	return values
}

type findingStep struct {
	Task   string
	Reason string
}

// Describe the next verification, not urgency or impact. Neither is
// established by the detection source, a score, or a version alone.
func findingNextStep(f model.Finding) findingStep {
	switch f.SourceStatus {
	case model.SourceStatusResolved:
		return findingStep{"解消の根拠を確認", "検出元では解決済みです。反映と再検査の記録を確認してください。"}
	case model.SourceStatusSuppressed:
		return findingStep{"抑制の理由を確認", "検出元で抑制中です。対象と理由を確認してください。"}
	case model.SourceStatusActive:
		if f.TriageStatus == model.TriageStatusClosed || f.TriageStatus == model.TriageStatusRiskAccepted {
			return findingStep{"前回の判断を確認", "検出元には記録が残っています。判断時の条件と照合してください。"}
		}
		if f.Category == "vulnerability" && f.PackageName != "" {
			if f.FixedVersion != "" {
				return findingStep{"配備版と修正版を照合", "検出元に修正版の記録があります。配備状況は未確認です。"}
			}
			return findingStep{"利用中の版を確認", "修正版の記録がなく、配備状況は未確認です。"}
		}
		return findingStep{"対象範囲を確認", "検出元で有効な記録です。対象資産と観測時点を照合してください。"}
	default:
		return findingStep{"検出元の状態を確認", "現在の状態を判断できる記録がありません。"}
	}
}

func (step findingStep) withDeployment(v deploymentView) findingStep {
	if !v.HasVersion {
		return step
	}
	switch step.Task {
	case "配備版と修正版を照合":
		step.Reason = "手入力した配備版と、検出元が示す修正版を環境ごとに照合してください。"
	case "利用中の版を確認":
		step.Reason = "検出元に修正版の記録がありません。手入力した配備版と対象範囲を確認してください。"
	}
	return step
}

type findingGroup struct {
	Label string
	Rows  []nativeFindingRow
}

// Group only the bounded page, retaining every record in original order
// within its group. A missing CVE is a display bucket, never a correlation.
func groupFindingRows(rows []nativeFindingRow, view string) []findingGroup {
	var groups []findingGroup
	index := make(map[string]int)
	for _, row := range rows {
		var label string
		switch view {
		case "owner":
			label = "担当未設定"
			if row.Assignment != nil && row.Assignment.OwnerGroup > 0 {
				label = fmt.Sprintf("担当グループ %d", row.Assignment.OwnerGroup)
			}
		case "asset":
			label = "資産 " + row.AssetID
			if row.AssetNativeID != "" {
				label = row.AssetNativeID + "（" + row.AssetID + "）"
			}
		case "environment":
			label = "環境の記録なし"
			if row.AssetEnvironment != "" {
				label = "環境 " + row.AssetEnvironment
			}
			if row.Context.Names != "" {
				label = "環境 " + row.Context.Names
			}
		case "action":
			label = row.Step.Task
		case "cve":
			label = "CVE の指定なし"
			if row.Category == "vulnerability" && row.VulnerabilityID != "" {
				ids, err := threat.NormalizeOfflineCVEs([]string{row.VulnerabilityID})
				if err == nil && len(ids) == 1 && ids[0] == row.VulnerabilityID {
					label = row.VulnerabilityID
				}
			}
		default:
			return nil
		}
		idx, ok := index[label]
		if !ok {
			idx = len(groups)
			index[label] = idx
			groups = append(groups, findingGroup{Label: label})
		}
		groups[idx].Rows = append(groups[idx].Rows, row)
	}
	return groups
}

func attachFindingList(rows []nativeFindingRow, query string) {
	if query == "" {
		return
	}
	suffix := "?list=" + url.QueryEscape(query)
	for i := range rows {
		rows[i].DetailURL += suffix
	}
}
