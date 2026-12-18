package notification

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/g-kari/dependabot-alert-notice/internal/model"
	"github.com/g-kari/dependabot-alert-notice/internal/store"
)

// Losing coverage cannot create a second resolution or reopen. Only carry
// comparison state inside the same authorized target and inventory version.
func keepConfirmedStatus(before, after store.NotificationSnapshot) {
	for key, scope := range after {
		previous := before[key]
		for id, f := range scope.Findings {
			f.LastConfirmed = f.Status
			if f.Status == model.SourceStatusUnknown {
				f.LastConfirmed = previous.Findings[id].LastConfirmed
			}
			scope.Findings[id] = f
		}
		// A filtered or temporarily missing finding is not a new baseline.
		// Copy only already delivered facts for this still-authorized target.
		// The unchanged records compare equal and never enter the message.
		for id, prior := range previous.Findings {
			if _, present := scope.Findings[id]; !present {
				scope.Findings[id] = prior
			}
		}
	}
}

// The queue and the message must agree on what constitutes a change, even
// when the raw coverage codes differ (success and success_zero).
func scopeChanged(before store.NotificationSnapshot, key string, current store.NotificationScope) bool {
	previous, known := before[key]
	coverage := coverageLabel(current.Coverage)
	return coverage != coverageLabel(previous.Coverage) && (known || coverage != "取得確認") ||
		!maps.Equal(previous.Findings, current.Findings)
}

// Only fixed source names, fixed labels and counts reach either transport.
// Counts describe changed observations, never the size of an unseen backlog.
func findingSummary(before, after store.NotificationSnapshot) string {
	changes := map[string]map[string]int{}
	for key, current := range after {
		if !store.IsConnectorStatusSourceV2(current.Source) || !scopeChanged(before, key, current) {
			continue
		}
		previous, known := before[key]
		counts := changes[current.Source]
		if counts == nil {
			counts = map[string]int{}
			changes[current.Source] = counts
		}
		counts[coverageLabel(current.Coverage)]++
		for id, f := range current.Findings {
			prior, seen := previous.Findings[id]
			if seen && prior == f {
				continue
			}
			if f.Revision > prior.Revision {
				counts["判断変更"]++
				if f.Triage == model.TriageStatusClosed {
					counts["判断終了"]++
				}
			}
			switch f.Status {
			case model.SourceStatusActive:
				switch {
				case !known:
					counts["初回確認"]++
				case !seen:
					counts["新規確認"]++
				case prior.LastConfirmed == model.SourceStatusResolved:
					counts["再発"]++
				default:
					counts["更新"]++
				}
				if f.Severity == model.SeverityCritical {
					counts["重大"]++
				}
				if f.Severity == model.SeverityHigh {
					counts["高"]++
				}
			case model.SourceStatusResolved:
				if prior.LastConfirmed == model.SourceStatusActive {
					counts["検出元で解消"]++
				}
			case model.SourceStatusSuppressed:
				counts["検出元で抑制"]++
			default:
				counts["状態保留"]++
			}
		}
	}
	var lines []string
	for _, source := range slices.Sorted(maps.Keys(changes)) {
		counts := changes[source]
		if len(counts) == 0 {
			continue
		}
		parts := []string{source}
		for _, label := range []string{"初回確認", "新規確認", "再発", "更新", "重大", "高", "判断変更", "判断終了", "検出元で解消", "検出元で抑制", "状態保留", "取得失敗", "権限不足", "部分取得", "取得不明", "未収集", "取得確認"} {
			if n := counts[label]; n > 0 {
				parts = append(parts, fmt.Sprintf("%s %d", label, n))
			}
		}
		lines = append(lines, strings.Join(parts, " ・ "))
	}
	if len(lines) == 0 {
		return ""
	}
	return "Finding の差分（重大・高は検出中の内数、取得状況は対象数）\n" + strings.Join(lines, "\n")
}

func coverageLabel(status string) string {
	switch status {
	case "success", "success_zero":
		return "取得確認"
	case "partial":
		return "部分取得"
	case "failed":
		return "取得失敗"
	case "permission_denied":
		return "権限不足"
	case "not_collected":
		return "未収集"
	case "":
		return ""
	default:
		return "取得不明"
	}
}
