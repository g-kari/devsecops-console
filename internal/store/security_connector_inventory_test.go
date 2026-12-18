package store

import (
	"context"
	"errors"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

const (
	inventoryActor = "10000000-0000-4000-8000-000000000001"
	otherActor     = "20000000-0000-4000-8000-000000000002"
)

func TestConnectorCoverageKeepsVersionsSubjectsAndHistoricalEvidenceSeparate(t *testing.T) {
	db := newConnectorStatusStore(t)
	ctx := context.Background()
	start := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	cut := start.Add(time.Hour + time.Nanosecond)
	end := cut.Add(time.Hour)
	repo := ConnectorTarget{Kind: "repository", Scope: "org/app", Subject: inventoryActor}
	other := repo
	other.Subject = otherActor
	removed := repo
	removed.Scope = "org/removed"
	source := "dependabot"
	save := func(rev int64, from, until time.Time, state string, targets ...ConnectorTarget) {
		t.Helper()
		if err := db.SaveConnectorInventory(ctx, ConnectorInventory{Source: source, Revision: rev, ValidFrom: from, ValidUntil: until, State: state, Targets: targets}); err != nil {
			t.Fatal(err)
		}
	}
	query := func(at time.Time) ConnectorCoveragePage {
		t.Helper()
		p, err := db.QueryConnectorCoverage(ctx, ConnectorStatusQuery{Source: source, AsOf: at, Limit: 50})
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	save(1, start, cut, "complete", removed, repo)
	save(2, cut, end, "complete", other, repo)
	save(3, end, end.Add(time.Hour), "known_empty")
	save(4, end.Add(time.Hour), end.Add(2*time.Hour), "not_configured")
	zero := 0
	bind := func(n int, rev int64, target ConnectorTarget, when time.Time) {
		t.Helper()
		id := insertConnectorStatusRun(t, db, n, source, target.Scope, "success", "full", when, &when)
		if err := db.RecordConnectorEvidence(ctx, ConnectorEvidence{Source: source, Revision: rev, Target: target, RunID: id, ResultCount: &zero}); err != nil {
			t.Fatal(err)
		}
	}
	bind(1, 2, other, cut)
	bind(2, 1, repo, start) // Late arrival from the old configuration.
	bind(3, 1, removed, start)
	insertConnectorStatusRun(t, db, 4, source, repo.Scope, "success", "full", cut, &cut) // Legacy, no proof.
	got := query(cut)
	if got.Total != 2 || got.Items[0].Status != "not_collected" || got.Items[0].LatestAttempt != nil || got.Items[1].Status != "success_zero" || len(got.Groups) != 2 || *got.Groups[0].CoverageRate != 0 || *got.Groups[1].CoverageRate != 1 {
		t.Fatalf("scope or subject mismatch: %+v", got)
	}
	if old := query(cut.Add(-time.Nanosecond)); old.Total != 2 || *old.Revision != 1 || *old.Groups[0].AssetDenominator != 2 || *old.Groups[0].VerifiedTargets != 2 {
		t.Fatalf("lost history: %+v", old)
	}
	for at, want := range map[time.Time]string{start.Add(-time.Nanosecond): "unknown", end: "known_empty", end.Add(time.Hour): "not_configured", end.Add(2 * time.Hour): "unknown"} {
		if p := query(at); p.InventoryState != want || p.Total != 0 || p.Items == nil || len(p.Groups) != 0 {
			t.Fatalf("at %s want %q, got %+v", at, want, p)
		}
	}
	restored := end.Add(3 * time.Hour)
	save(5, restored, restored.Add(time.Hour), "complete", removed)
	if p := query(restored); p.Total != 1 || p.Items[0].Status != "not_collected" || p.Items[0].LastSuccess != nil {
		t.Fatalf("removed scope inherited its old success: %+v", p)
	}
	for i, tc := range []struct {
		source, scope string
		from, until   time.Time
	}{
		{source, repo.Scope, start, cut}, {source, repo.Scope, cut, end}, {"github_code_scanning", repo.Scope, cut, cut}, {source, "org/App", cut, cut},
	} {
		id := insertConnectorStatusRun(t, db, 10+i, tc.source, tc.scope, "success", "full", tc.from, &tc.until)
		if err := db.RecordConnectorEvidence(ctx, ConnectorEvidence{Source: source, Revision: 2, Target: repo, RunID: id, ResultCount: &zero}); err == nil {
			t.Errorf("accepted cross-boundary receipt %+v", tc)
		}
	}
}

func TestConnectorCoverageDoesNotInferZeroOrCombineSelectionOrigins(t *testing.T) {
	db := newConnectorStatusStore(t)
	ctx := context.Background()
	at := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	tgt := ConnectorTarget{Kind: "cve_selection", Scope: "cves-sha256:" + strings.Repeat("1", 64), Subject: inventoryActor}
	for i, source := range []string{"epss_feed", "kev_feed", "kev_offline", "epss_offline"} {
		inv := ConnectorInventory{Source: source, Revision: 1, ValidFrom: at.Add(-time.Hour), ValidUntil: at.Add(time.Hour), State: "complete", Targets: []ConnectorTarget{tgt}}
		if err := db.SaveConnectorInventory(ctx, inv); err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			id := insertConnectorStatusRun(t, db, 55, source, tgt.Scope, "success", "full", at, &at)
			if err := db.RecordConnectorEvidence(ctx, ConnectorEvidence{Source: source, Revision: 1, Target: tgt, RunID: id}); err != nil {
				t.Fatal(err)
			}
		}
		p, err := db.QueryConnectorCoverage(ctx, ConnectorStatusQuery{Source: source, AsOf: at, Limit: 1})
		if err != nil || len(p.Items) != 1 || p.Groups[0].AssetDenominator != nil || p.Items[0].ResultCount != nil {
			t.Fatalf("%s invalid selection: %+v, %v", source, p, err)
		}
		if i == 0 {
			if p.Items[0].Status != "unknown" || p.Groups[0].CoverageRate != nil {
				t.Fatalf("unverified count treated as zero: %+v", p)
			}
		} else if p.Items[0].Status != "not_collected" || p.Items[0].LastSuccess != nil {
			t.Fatalf("%s borrowed another origin: %+v", source, p)
		}
	}
}

func TestConnectorInventoryPreservesOldDatabaseAndSeparatesTrivyKinds(t *testing.T) {
	ctx := context.Background()
	at := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	path := filepath.Join(t.TempDir(), "inventory.db")
	db, err := NewWithPath(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if db != nil {
			_ = db.Close()
		}
	}()
	scope := "fixture:ci:primary"
	legacy := insertConnectorStatusRun(t, db, 40, "trivy", scope, "success", "full", at, &at)
	if _, err := db.db.Exec(`DROP TABLE connector_target_evidence; DROP TABLE connector_targets; DROP TABLE connector_inventories`); err != nil {
		t.Fatal(err)
	}
	reopen := func() {
		t.Helper()
		if err := db.Close(); err != nil {
			t.Fatal(err)
		}
		db, err = NewWithPath(path)
		if err != nil {
			t.Fatal(err)
		}
	}
	reopen()
	q := ConnectorStatusQuery{Source: "trivy", AsOf: at, Limit: 20}
	p, err := db.QueryConnectorCoverage(ctx, q)
	if err != nil || p.HasHistory || p.InventoryState != "unknown" {
		t.Fatalf("invented migration evidence: %+v, %v", p, err)
	}
	status, err := db.QueryConnectorStatusPage(ctx, q)
	if err != nil || status.Items[0].LatestAttempt.ID != legacy {
		t.Fatalf("lost old status: %+v %v", status, err)
	}
	inv := ConnectorInventory{Source: "trivy", Revision: 5, ValidFrom: at, ValidUntil: at.Add(time.Hour), State: "complete", Targets: []ConnectorTarget{
		{Kind: "filesystem", Scope: scope, Subject: inventoryActor},
		{Kind: "container_image", Scope: scope, Subject: inventoryActor},
	}}
	if err := db.SaveConnectorInventory(ctx, inv); err != nil {
		t.Fatal(err)
	}
	id := insertConnectorStatusRun(t, db, 41, "trivy", scope, "success", "partial", at, &at)
	e := ConnectorEvidence{Source: "trivy", Revision: 5, Target: inv.Targets[0], RunID: id, ResultCount: new(0)}
	if err := db.RecordConnectorEvidence(ctx, e); err == nil {
		t.Fatal("partial zero treated as verified")
	}
	e.ResultCount = nil
	if err := db.RecordConnectorEvidence(ctx, e); err != nil {
		t.Fatal(err)
	}
	e.Target = inv.Targets[1]
	if err := db.RecordConnectorEvidence(ctx, e); err == nil {
		t.Fatal("same receipt attributed twice")
	}
	reopen()
	before := previewDatabaseState(t, db)
	p, err = db.QueryConnectorCoverage(ctx, q)
	if err != nil || len(p.Groups) != 2 || p.Items[0].Status != "not_collected" || p.Items[1].Status != "partial" {
		t.Fatalf("shared Trivy scope: %+v %v", p, err)
	}
	if !reflect.DeepEqual(before, previewDatabaseState(t, db)) {
		t.Fatal("read wrote to database")
	}
	if _, err := db.db.Exec("UPDATE connector_targets SET subject='private'"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.QueryConnectorCoverage(ctx, q); !errors.Is(err, ErrInvalidConnectorSnapshot) {
		t.Fatalf("invalid retained subject: %v", err)
	}
}

func TestConnectorCoverageCountsVerifiedLatestOnlyBeforeFilteringAndPaging(t *testing.T) {
	db := newConnectorStatusStore(t)
	ctx := context.Background()
	at := time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC)
	inv := ConnectorInventory{Source: "github_code_scanning", Revision: 4, ValidFrom: at.Add(-time.Hour), ValidUntil: at.Add(time.Hour), State: "complete"}
	for _, name := range []string{"a", "b", "c", "d", "e", "f", "g"} {
		inv.Targets = append(inv.Targets, ConnectorTarget{Kind: "repository", Scope: "org/" + name, Subject: inventoryActor})
	}
	if err := db.SaveConnectorInventory(ctx, inv); err != nil {
		t.Fatal(err)
	}
	record := func(n, idx int, result, coverage string, count *int, denied bool, start, finish time.Time) string {
		t.Helper()
		target := inv.Targets[idx]
		id := insertConnectorStatusRun(t, db, n, inv.Source, target.Scope, result, coverage, start, &finish)
		if err := db.RecordConnectorEvidence(ctx, ConnectorEvidence{Source: inv.Source, Revision: inv.Revision, Target: target, RunID: id, PermissionDenied: denied, ResultCount: count}); err != nil {
			t.Fatal(err)
		}
		return id
	}
	latest := record(1, 0, "failed", "unknown", nil, true, at, at)
	earlier := record(2, 0, "success", "full", new(0), false, at.Add(-time.Second), at)
	record(3, 1, "partial", "partial", nil, false, at, at)
	record(4, 2, "failed", "unknown", nil, false, at, at)
	record(5, 3, "success", "full", new(0), false, at, at)
	record(6, 4, "success", "full", new(10), false, at, at)
	record(7, 5, "success", "partial", nil, false, at, at)
	q := ConnectorStatusQuery{Source: inv.Source, AsOf: at, Limit: 50}
	read := func() ConnectorCoveragePage {
		t.Helper()
		p, err := db.QueryConnectorCoverage(ctx, q)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	p := read()
	for i, want := range []string{"permission_denied", "partial", "failed", "success_zero", "success", "partial", "not_collected"} {
		if got := p.Items[i].Status; got != want {
			t.Errorf("item %d=%s want %s", i, got, want)
		}
	}
	if item := p.Items[0]; item.LatestAttempt.ID != latest || item.LastSuccess.ID != earlier || item.ResultCount != nil {
		t.Fatalf("prior success hid failure: %+v", item)
	}
	q.Limit = 1
	q.Offset = 3
	p = read()
	g := p.Groups[0]
	if len(p.Items) != 1 || p.Total != 7 || p.Items[0].Scope != "org/d" || *g.AssetDenominator != 7 || *g.VerifiedTargets != 2 || *g.CoverageRate != 2.0/7 {
		t.Fatalf("page changed denominator: %+v", p)
	}
	q.Scope = "org/d"
	q.Offset = 0
	if filtered := read(); filtered.Total != 1 || *filtered.Groups[0].AssetDenominator != 7 {
		t.Fatalf("scope changed denominator: %+v", filtered)
	}
	record(8, 3, "success", "full", new(0), false, at, at.Add(time.Nanosecond))
	if future := read(); future.Items[0].Status != "unknown" || !future.Items[0].LatestAttempt.Future || future.Items[0].ResultCount != nil || future.Groups[0].CoverageRate != nil {
		t.Fatalf("future counted: %+v", future)
	}
	if strings.Contains(securityQueryTestJSON(t, p), "private") {
		t.Fatal("receipt payload leaked")
	}
}

func TestConnectorCoverageRejectsInvalidAndOverlappingSnapshots(t *testing.T) {
	db := newConnectorStatusStore(t)
	ctx := context.Background()
	at := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	target := ConnectorTarget{Kind: "cve_selection", Scope: "cves-sha256:" + strings.Repeat("b", 64), Subject: inventoryActor}
	inv := ConnectorInventory{Source: "epss_offline", Revision: 1, ValidFrom: at, ValidUntil: at.Add(time.Hour), State: "complete", Targets: []ConnectorTarget{target}}
	if err := db.SaveConnectorInventory(ctx, inv); err != nil {
		t.Fatal(err)
	}
	inv.Revision++
	if err := db.SaveConnectorInventory(ctx, inv); err == nil {
		t.Fatal("accepted overlap")
	}
	inv.ValidFrom = inv.ValidUntil
	inv.ValidUntil = inv.ValidUntil.Add(time.Hour)
	for _, targets := range [][]ConnectorTarget{nil, {target, target}, {{Kind: "repository", Scope: "org/repo", Subject: inventoryActor}}, {{Kind: target.Kind, Scope: "https://user:private@example.com", Subject: inventoryActor}}, {{Kind: target.Kind, Scope: target.Scope, Subject: "private"}}} {
		inv.Targets = targets
		if err := db.SaveConnectorInventory(ctx, inv); err == nil || strings.Contains(err.Error(), "private") {
			t.Errorf("invalid inventory accepted or leaked: %v", err)
		}
	}
	q := ConnectorStatusQuery{Source: inv.Source, AsOf: at, Limit: 1}
	p, err := db.QueryConnectorCoverage(ctx, q)
	if err != nil || p.Total != 1 || p.Groups[0].AssetDenominator != nil || *p.Groups[0].TargetDenominator != 1 {
		t.Fatalf("CVE selection counted as asset: %+v, %v", p, err)
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := db.QueryConnectorCoverage(canceled, q); !errors.Is(err, context.Canceled) {
		t.Errorf("cancellation lost: %v", err)
	}
}
