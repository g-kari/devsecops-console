package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/g-kari/dependabot-alert-notice/internal/config"
	"github.com/g-kari/dependabot-alert-notice/internal/policy"
)

type findingTargetsKey struct{}

// WithFindingTargets snapshots monitoring targets for interactive reads. An
// unscoped context still permits reading all retained history for offline use.
func WithFindingTargets(ctx context.Context, targets []config.Target) context.Context {
	copyTargets := slices.Clone(targets)
	for i := range copyTargets {
		copyTargets[i].Excludes = slices.Clone(copyTargets[i].Excludes)
	}
	return context.WithValue(ctx, findingTargetsKey{}, copyTargets)
}

type findingReadScope struct {
	blocked        map[string]bool
	excludedAssets string
	table          string
	args           []any
}

// A repository can also carry findings from unrelated sources. Restrict only
// the source-native Dependabot rows, never the asset or the observation log.
// Keep this correlated lookup keyed by finding. The source-first daily index
// would scan the same source history for every excluded finding.
const nonDependabot = `NOT EXISTS (
	SELECT 1 FROM observations monitor INDEXED BY observations_latest_finding
	WHERE monitor.finding_id=retained.id AND monitor.source='dependabot'
)`

// readFindingScope evaluates the existing policy once per GitHub repository,
// inside the caller's transaction. Bind the blocked IDs once per statement,
// independently of LIMIT/OFFSET, without creating temporary tables or using a
// second connection. The common case without exclusions needs no extra joins.
func readFindingScope(ctx context.Context, tx *sql.Tx) (findingReadScope, error) {
	scope := findingReadScope{table: "findings"}
	targets, scoped := ctx.Value(findingTargetsKey{}).([]config.Target)
	if !scoped {
		return scope, nil
	}
	rows, err := tx.QueryContext(ctx, `SELECT id,native_id FROM assets
		WHERE provider='github' AND type='repository'`)
	if err != nil {
		return scope, fmt.Errorf("query monitored repositories: %w", err)
	}
	defer func() { _ = rows.Close() }()
	monitored := policy.MonitoringMatcher(targets)
	var blocked, excluded []string
	explicit := make(map[string]bool)
	for _, target := range targets {
		for _, name := range target.Excludes {
			if policy.Matches(target, target.Owner, name) {
				explicit[policy.NormalizeRepo(target.Owner, name)] = true
			}
		}
	}
	for rows.Next() {
		if err := ctx.Err(); err != nil {
			return scope, fmt.Errorf("check monitored repositories: %w", err)
		}
		var id, nativeID string
		if err := rows.Scan(&id, &nativeID); err != nil {
			return scope, fmt.Errorf("read monitored repository: %w", err)
		}
		owner, repo, ok := strings.Cut(nativeID, "/")
		if ok && !monitored(owner, repo) {
			blocked = append(blocked, id)
			if explicit[policy.NormalizeRepo(owner, repo)] {
				excluded = append(excluded, id)
			}
		}
	}
	if err := rows.Err(); err != nil {
		return scope, fmt.Errorf("iterate monitored repositories: %w", err)
	}
	if len(blocked) == 0 {
		return scope, nil
	}
	if len(excluded) > 0 {
		data, err := json.Marshal(excluded)
		if err != nil {
			return scope, fmt.Errorf("encode excluded assets: %w", err)
		}
		scope.excludedAssets = string(data)
	}
	encoded, err := json.Marshal(blocked)
	if err != nil {
		return scope, fmt.Errorf("encode excluded repositories: %w", err)
	}
	scope.blocked = make(map[string]bool, len(blocked))
	for _, id := range blocked {
		scope.blocked[id] = true
	}
	scope.table = `(SELECT * FROM findings retained
		WHERE retained.asset_id NOT IN (SELECT value FROM json_each(?)) OR ` + nonDependabot + ")"
	scope.args = []any{string(encoded)}
	return scope, nil
}

// Keep an excluded repository visible only when another source still needs it.
// Apply before pagination, leaving historical records intact.
func (scope findingReadScope) assetFilter() (string, []any) {
	if scope.excludedAssets == "" {
		return "", nil
	}
	return `(a.id NOT IN (SELECT value FROM json_each(?)) OR EXISTS (
 SELECT 1 FROM findings retained WHERE retained.asset_id=a.id AND ` + nonDependabot + `))`, []any{scope.excludedAssets}
}

// Per-asset summaries already know the asset ID. Do not reparse the full
// repository list for every row of the inventory.
func (scope findingReadScope) assetTable(id string) string {
	if scope.blocked[id] {
		return "(SELECT * FROM findings retained WHERE " + nonDependabot + ")"
	}
	return "findings"
}

// OutsideMonitoring identifies a retained Dependabot detail opened from a
// bookmark. Use the request snapshot instead of reading configuration twice.
func (d FindingDetail) OutsideMonitoring(ctx context.Context) bool {
	targets, scoped := ctx.Value(findingTargetsKey{}).([]config.Target)
	if !scoped || d.Finding.Source != "dependabot" || d.Asset.Provider != "github" || d.Asset.Type != "repository" {
		return false
	}
	owner, repo, ok := strings.Cut(d.Asset.NativeID, "/")
	return ok && !policy.IsMonitored(targets, owner, repo)
}
