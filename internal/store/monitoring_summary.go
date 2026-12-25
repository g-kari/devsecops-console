package store

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/config"
	"github.com/g-kari/dependabot-alert-notice/internal/coverage"
	"github.com/g-kari/dependabot-alert-notice/internal/policy"
)

// MonitoringCoverage checks the saved revision before falling back to current settings.
func (s *Store) MonitoringCoverage(ctx context.Context, q ConnectorStatusQuery, snapshot *config.Snapshot, now time.Time) (ConnectorCoveragePage, error) {
	page, err := s.QueryConnectorCoverage(ctx, q)
	if err == nil && snapshot != nil && q.Source == "dependabot" && page.Basis == "inventory" {
		// Apply explicit exclusions before totals, scope filters and pagination.
		// Keep the raw inventory intact for independent historical reads.
		var kept []ConnectorCoverageItem
		for _, item := range page.allTargets {
			owner, repo, ok := strings.Cut(item.Scope, "/")
			excluded := false
			if ok && item.Kind == "repository" {
				for _, target := range snapshot.Config.Targets {
					if policy.Matches(target, owner, repo) && target.IsExcluded(repo) {
						excluded = true
						break
					}
				}
			}
			if !excluded {
				kept = append(kept, item)
			}
		}
		if len(kept) != len(page.allTargets) {
			page.Groups = []ConnectorCoverageGroup{}
			page.Items = []ConnectorCoverageItem{}
			page.Total = 0
			page.ProjectTargets(kept, q.Scope)
		}
	}
	if err != nil || q.Source != "dependabot" || (page.HasHistory && (page.Basis != "saved_settings" || page.ValidUntil != nil)) {
		return page, err
	}

	settings := MonitoringSettings(snapshot)
	if page.Basis == "saved_settings" {
		// Don't display the last saved revision as active after a failed
		// database write, an out-of-band edit, or a clock reversal.
		if snapshot == nil || !page.MatchesSavedSettings(settings) || page.AsOf.After(now) {
			return ConnectorCoveragePage{Source: q.Source, AsOf: page.AsOf, Basis: "saved_settings", InventoryState: "unknown", HasHistory: true, Limit: q.Limit, Offset: q.Offset, Groups: []ConnectorCoverageGroup{}, Items: []ConnectorCoverageItem{}}, nil
		}
		return page, nil
	}
	if snapshot == nil {
		return page, nil
	}
	page.Basis, page.Revision, page.InventoryState = "current_settings", &settings.Revision, settings.State
	if page.InventoryState == "complete" {
		page.InventoryState = "open"
	}
	page.ProjectSettingsTargets(settings.Targets, q.Scope)
	return page, nil
}

// MonitoringSettings consumes only the monitoring policy. A configured login
// or credential source cannot prove who actually collected a receipt.
func MonitoringSettings(snapshot *config.Snapshot) DependabotSettings {
	d := DependabotSettings{State: "unknown"}
	if snapshot == nil {
		return d
	}
	d.Revision = snapshot.Revision
	inv, scopes, err := coverage.DependabotInputsFromSnapshot(snapshot)
	if err != nil || len(scopes) != len(inv.ExplicitScopes) {
		// Record an unknown boundary instead of carrying stale names forward.
		return d
	}
	switch {
	case snapshot.Config.Targets == nil:
		d.State = "not_configured"
	case inv.HasOwnerWideScopes:
		d.State = "open"
	case len(scopes) == 0:
		d.State = "known_empty"
	default:
		d.State = "complete"
	}
	add := func(kind, scope string) {
		d.Targets = append(d.Targets, ConnectorTarget{Kind: kind, Scope: scope, Subject: "unknown"})
	}
	var owners []string
	for _, t := range snapshot.Config.Targets {
		if t.Repo == "" {
			owners = append(owners, t.Owner)
		}
	}
	slices.Sort(owners)
	for _, owner := range slices.Compact(owners) {
		add("owner", owner)
	}
	for _, scope := range scopes {
		add("repository", scope)
	}
	return d
}

// MonitoringSummary is a bounded, name-free projection of the complete snapshot.
// A group is one principal and target kind. Never combine different denominators.
func (p ConnectorCoveragePage) MonitoringSummary(targets []config.Target) string {
	switch p.InventoryState {
	case "not_configured":
		return "未設定"
	case "known_empty":
		return "設定対象なし（収集結果ではありません）"
	case "unknown", "":
		if p.expired {
			return "台帳の期限切れ（対象数・収集結果は不明）"
		}
		return "台帳未確認（対象数・収集結果は不明）"
	}
	type counts struct {
		kind, subject                                                   string
		total, success, zero, denied, partial, failed, missing, unknown int
		last                                                            time.Time
	}
	var groups []counts
	allowed := policy.MonitoringMatcher(targets)
	for _, item := range p.allTargets {
		// Only Dependabot has the current repository policy represented by targets.
		// Other sources supply their own independent recorded inventory.
		if p.Source == "dependabot" && item.Kind == "repository" {
			owner, repo, ok := strings.Cut(item.Scope, "/")
			if !ok || !allowed(owner, repo) {
				continue
			}
		}
		if item.Kind == "owner" {
			continue
		}
		n := len(groups)
		if n == 0 || groups[n-1].kind != item.Kind || groups[n-1].subject != item.Subject {
			if n >= 6 {
				return "収集主体・種類が多いため、設定対象台帳で個別に確認してください"
			}
			groups = append(groups, counts{kind: item.Kind, subject: item.Subject})
		}
		g := &groups[len(groups)-1]
		g.total++
		switch item.Status {
		case "success_zero":
			g.zero++
			g.success++
		case "success":
			g.success++
		case "permission_denied":
			g.denied++
		case "partial":
			g.partial++
		case "failed":
			g.failed++
		case "not_collected":
			g.missing++
		default:
			g.unknown++
		}
		if run := item.LastSuccess; run != nil && !run.Future && run.FinishedAt != nil && run.FinishedAt.After(g.last) {
			g.last = *run.FinishedAt
		}
	}
	if len(groups) == 0 {
		return "監視範囲内の個別対象は未確認（母数不明）"
	}
	var lines []string
	for i, g := range groups {
		total := fmt.Sprint(g.total)
		if p.InventoryState != "complete" {
			total = fmt.Sprintf("不明（個別指定%d件）", g.total)
		}
		if p.Basis != "inventory" {
			lines = append(lines, fmt.Sprintf("対象%s ／ 収集主体が未確認のため取得結果は不明", total))
			continue
		}
		last := "不明"
		if !g.last.IsZero() {
			last = g.last.UTC().Format(time.RFC3339)
		}
		prefix := ""
		if len(groups) > 1 {
			prefix = fmt.Sprintf("区分%d %s ／ ", i+1, g.kind)
		}
		lines = append(lines, fmt.Sprintf("%s対象%s ／ 確認成功%d（うち0件確認%d） ／ 権限不足%d ／ 未取得%d ／ 部分成功%d ／ 失敗%d ／ 不明%d ／ 最終成功 %s", prefix, total, g.success, g.zero, g.denied, g.missing, g.partial, g.failed, g.unknown, last))
	}
	return strings.Join(lines, "\n")
}
