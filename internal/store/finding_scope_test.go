package store

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/config"
)

func TestFindingScopeChecksDependabotByFindingID(t *testing.T) {
	s := newSecurityQueryTestStore(t)
	insertSecurityQueryAsset(t, s, "a", "example/blocked")
	ctx := WithFindingTargets(t.Context(), []config.Target{{Owner: "example", Excludes: []string{"blocked"}}})
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	scope, err := readFindingScope(ctx, tx)
	if err != nil {
		t.Fatal(err)
	}
	rows, err := tx.QueryContext(ctx, "EXPLAIN QUERY PLAN SELECT count(*) FROM "+scope.table, scope.args...)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var lookup string
	for rows.Next() {
		var id, parent, unused int
		var detail string
		if err := rows.Scan(&id, &parent, &unused, &detail); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(detail, "monitor ") {
			lookup = detail
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(lookup, "finding_id=?") {
		t.Fatalf("expected a per-finding observation lookup, got %q", lookup)
	}
}

func TestOverviewBulkExclusionAndRestoration(t *testing.T) {
	s := newSecurityQueryTestStore(t)
	const n = 4000
	for _, statement := range []string{
		`WITH RECURSIVE seq(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM seq WHERE n<=4000)
		 INSERT INTO assets(id,type,provider,account,region,native_id,environment,criticality,body_json)
		 SELECT n,'repository','github','example','','example/service-'||n,'','','{}' FROM seq`,
		`INSERT INTO findings(id,category,asset_id,canonical_key,severity,triage_status,source_status,first_seen,last_seen,fingerprint,body_json)
		 SELECT 'f-'||id,'vulnerability',id,id,'low','new','active','2026-01-01T00:00:00Z','2026-01-01T00:00:00Z','hash','{}' FROM assets`,
		`INSERT INTO observations(id,source,account,source_finding_id,finding_id,ingest_run_id,raw_ref,observed_at,fingerprint,body_json)
		 SELECT 'o-'||id,'dependabot','example',id,id,'test-run','','2026-01-01T00:00:00Z','hash','{}' FROM findings`,
	} {
		if _, err := s.db.Exec(statement); err != nil {
			t.Fatal(err)
		}
	}
	excluded := make([]string, n)
	for i := range excluded {
		excluded[i] = fmt.Sprintf(" SERVICE-%d ", i+1)
	}
	for _, blocked := range [][]string{excluded, nil} {
		start := time.Now()
		ctx := WithFindingTargets(t.Context(), []config.Target{{Owner: "EXAMPLE", Excludes: blocked}})
		view, err := s.QuerySecurityOverview(ctx, start)
		want := n + 1 - len(blocked)
		if err != nil || view.Total != want || view.Active != want || view.Assets != n+1 ||
			view.AssetsWithoutFindings != len(blocked) || len(view.Sources) != 1 || view.Sources[0].Count != want {
			t.Fatalf("excluded %d, want %d remaining: %+v, %v", len(blocked), want, view, err)
		}
		t.Logf("excluded=%d, active=%d, elapsed=%v", len(blocked), view.Active, time.Since(start))
	}
}

func TestFindingScopeBeforeCountPagingAndSourceProjection(t *testing.T) {
	s := newSecurityQueryTestStore(t)
	insertSecurityQueryAsset(t, s, "a", "example/shared")
	insertSecurityQueryAsset(t, s, "b", "example/kept")
	insertSecurityQueryAsset(t, s, "c", "unconfigured/repo")
	at := time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)
	for i, item := range []struct{ id, asset, source string }{
		{"other-source", "a", "github_code_scanning"},
		{"visible", "b", "dependabot"},
		{"excluded", "a", "dependabot"},
		{"no-target", "c", "dependabot"},
	} {
		observed := at.Add(time.Duration(i) * time.Minute)
		insertSecurityQueryFinding(t, s, item.id, item.asset, "high", "active", observed, map[string]any{"vulnerability_id": "CVE-2099-1111"})
		insertSecurityQueryObservation(t, s, item.id, item.source, i+1, observed)
	}

	// The specific target cannot override the broad target's exclusion.
	targets := []config.Target{{Owner: " Example ", Excludes: []string{" SHARED "}}, {Owner: "example", Repo: "shared"}}
	ctx := WithFindingTargets(context.Background(), targets)
	targets[0].Excludes[0] = "kept"
	query := FindingQuery{Limit: 1}
	first, err := s.QueryFindingsPage(ctx, query)
	if err != nil || first.Total != 2 || len(first.Items) != 1 || first.Items[0].ID != "visible" {
		t.Fatalf("first page should skip both newer hidden rows: %+v, %v", first, err)
	}
	second, err := s.QueryFindingsPage(ctx, FindingQuery{Limit: 1, Offset: 1})
	if err != nil || second.Total != 2 || len(second.Items) != 1 || second.Items[0].ID != "other-source" {
		t.Fatalf("second page should retain other source: %+v, %v", second, err)
	}
	related, err := s.QueryRelatedFindings(ctx, "visible", query)
	if err != nil || related.Total != 1 || len(related.Items) != 1 || related.Items[0].ID != "other-source" {
		t.Fatalf("related: %+v, %v", related, err)
	}
	query.Source = "dependabot"
	saved, err := s.QuerySavedFindings(ctx, query, "", CheckScope)
	if err != nil || saved.Total != 1 || len(saved.Items) != 1 || saved.Items[0].ID != "visible" {
		t.Fatalf("saved task filter: %+v, %v", saved, err)
	}
	actions, total, err := s.QueryActionEvidence(ctx, query)
	if err != nil || total != 1 || len(actions) != 1 || actions[0].ID != "visible" {
		t.Fatalf("action evidence total=%d, items=%+v, err=%v", total, actions, err)
	}
	assets, err := s.QueryConsoleAssetsPage(ctx, ConsoleAssetQuery{Provider: "github", Source: "dependabot", Limit: 5})
	if err != nil || assets.Total != 1 || len(assets.Items) != 1 || assets.Items[0].ID != "b" {
		t.Fatalf("asset source filter: %+v, %v", assets, err)
	}
	shared, err := s.QueryConsoleAssetsPage(ctx, ConsoleAssetQuery{Search: "shared", Limit: 5})
	if err != nil || len(shared.Items) != 1 || shared.Items[0].Findings != 1 || shared.Items[0].Active != 1 ||
		!shared.Items[0].LastObserved.Equal(at) || !slices.Equal(shared.Items[0].Sources, []string{"github_code_scanning"}) {
		t.Fatalf("asset summary: %+v, %v", shared, err)
	}
	overview, err := s.QuerySecurityOverview(ctx, at.Add(time.Hour))
	want := []SecuritySourceCount{{Source: "dependabot", Count: 1}, {Source: "github_code_scanning", Count: 1}}
	if err != nil || overview.Total != 2 || overview.High != 2 || overview.Active != 2 || len(overview.Severe) != 2 ||
		!slices.Equal(overview.Sources, want) || overview.Assets != 3 || overview.AssetsWithoutFindings != 1 {
		t.Fatalf("overview: %+v, %v", overview, err)
	}

	empty := WithFindingTargets(context.Background(), nil)
	none, err := s.QueryFindingsPage(empty, query)
	if err != nil || none.Total != 0 {
		t.Fatalf("no monitored targets: %+v, %v", none, err)
	}
	all, err := s.QueryFindingsPage(context.Background(), query)
	if err != nil || all.Total != 3 {
		t.Fatalf("retained Dependabot records: %+v, %v", all, err)
	}
}
