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

// RecordedMonitoringCoverage reads the saved inventory at the evaluation time,
// without projecting the current configuration onto historical evidence.
func (s *Store) RecordedMonitoringCoverage(ctx context.Context, q ConnectorStatusQuery) (ConnectorCoveragePage, error) {
	page, err := s.QueryConnectorCoverage(ctx, q)
	if err == nil {
		page.summaryUsesPageTargets = true
	}
	return page, err
}

// MonitoringCoverage checks the saved revision before falling back to current settings.
func (s *Store) MonitoringCoverage(ctx context.Context, q ConnectorStatusQuery, snapshot *config.Snapshot, now time.Time) (ConnectorCoveragePage, error) {
	page, err := s.QueryConnectorCoverage(ctx, q)
	if err == nil && snapshot != nil && q.Source == "dependabot" && page.Basis == "inventory" && page.InventoryState != "unknown" {
		// Filter once, before grouping and pagination. This is an overlay of
		// retained evidence on today's policy, not a rewrite of the inventory.
		settings := MonitoringSettings(snapshot)
		if settings.State == "unknown" {
			return ConnectorCoveragePage{Source: q.Source, AsOf: page.AsOf, Basis: "current_settings", InventoryState: "unknown", Groups: []ConnectorCoverageGroup{}, Items: []ConnectorCoverageItem{}, Limit: q.Limit, Offset: q.Offset}, nil
		}
		allowed := policy.MonitoringMatcher(snapshot.Config.Targets)
		owners := make(map[string]bool)
		for _, target := range settings.Targets {
			if target.Kind == "owner" {
				owners[strings.ToLower(target.Scope)] = true
			}
		}
		var kept []ConnectorCoverageItem
		seenRepos := make(map[string]bool)
		seenOwners := make(map[string]bool)
		for _, item := range page.allTargets {
			if item.Kind == "repository" {
				owner, repo, ok := strings.Cut(item.Scope, "/")
				if !ok || !allowed(owner, repo) {
					continue
				}
				seenRepos[strings.ToLower(item.Scope)] = true
			} else if item.Kind == "owner" {
				if !owners[strings.ToLower(item.Scope)] {
					continue
				}
				seenOwners[strings.ToLower(item.Scope)] = true
			} else {
				// Dependabot's configured target kinds are repository and owner.
				continue
			}
			kept = append(kept, item)
		}
		// A valid complete/known-empty inventory already represents the
		// enumerated targets (owner placeholders are forbidden in such
		// inventories). Trust that enumeration only if it is bound to the
		// same applied revision and no item conflicts with today's policy.
		sameEnumeration := page.Revision != nil && *page.Revision == settings.Revision &&
			(page.InventoryState == "complete" || page.InventoryState == "known_empty") &&
			len(kept) == len(page.allTargets)
		for _, target := range settings.Targets {
			if target.Kind == "repository" && !seenRepos[strings.ToLower(target.Scope)] {
				sameEnumeration = false
			}
		}
		for _, target := range settings.Targets {
			if target.Kind == "owner" && sameEnumeration {
				continue
			}
			if target.Kind == "repository" && seenRepos[strings.ToLower(target.Scope)] || target.Kind == "owner" && seenOwners[strings.ToLower(target.Scope)] {
				continue
			}
			// A newly selected scope has no attributable historic receipt.
			// Show it separately as unknown rather than a successful zero.
			kept = append(kept, ConnectorCoverageItem{ConnectorTarget: target, Status: "unknown"})
			page.InventoryState = "open"
		}
		switch settings.State {
		case "known_empty", "not_configured":
			kept = nil
			page.InventoryState = settings.State
		case "open":
			// Owner-wide scope can include repositories omitted by a previous
			// explicit selection or exclusion. Do not treat old enumeration as
			// complete after the policy revision changes.
			if !sameEnumeration {
				page.InventoryState = "open"
			}
		}
		slices.SortFunc(kept, func(a, b ConnectorCoverageItem) int {
			if n := strings.Compare(a.Kind, b.Kind); n != 0 {
				return n
			}
			if n := strings.Compare(a.Subject, b.Subject); n != 0 {
				return n
			}
			return strings.Compare(a.Scope, b.Scope)
		})
		page.Groups, page.Items, page.Total = []ConnectorCoverageGroup{}, []ConnectorCoverageItem{}, 0
		page.summaryUsesPageTargets = true
		page.CurrentPolicyRevision = &settings.Revision
		page.ProjectTargets(kept, q.Scope)
	}
	if err == nil && snapshot == nil && q.Source == "dependabot" && page.Basis == "inventory" {
		page.summaryUsesPageTargets = true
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
		if p.Source == "dependabot" && !p.summaryUsesPageTargets && item.Kind == "repository" {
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
