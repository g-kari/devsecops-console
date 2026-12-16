package web

import (
	"context"
	"html"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/model"
	"github.com/g-kari/dependabot-alert-notice/internal/store"
)

func TestFindingActionsReadOnlyPage(t *testing.T) {
	srv, db := newFindingsAPITestServer(t)
	const route = "/findings/actions"
	first := seedConsoleDependabot(t, db, "service", 1, "CVE-2099-0001")
	second := seedConsoleDependabot(t, db, "other", 2, "CVE-2099-0001")
	unrelated := seedConsoleDependabot(t, db, "unrelated", 3, "GHSA-example")
	imported, nativeID := seedConsoleTrivy(t, db)
	before := nativeSnapshot(t, db)

	const query = "cve=CVE-2099-0001&limit=1&offset=0&source=dependabot&view=asset"
	list := nativeConsoleRequest(t, srv, http.MethodGet, "/findings?"+query, http.StatusOK)
	if !strings.Contains(list, `href="/findings/actions?`+html.EscapeString(query)+`"`) {
		t.Fatal("actions link lost the original filters")
	}
	page := nativeConsoleRequest(t, srv, http.MethodGet, route+"?"+query, http.StatusOK)
	for _, want := range []string{
		"記録 全2件", "表示中の記録 1件", "部分取得",
		`href="/findings?` + html.EscapeString(query) + `"`,
		`rel="next" href="/findings/actions?cve=CVE-2099-0001&amp;limit=1&amp;offset=1&amp;source=dependabot&amp;view=asset"`,
	} {
		if !strings.Contains(page, want) {
			t.Errorf("missing filtered page value %q", want)
		}
	}
	if strings.Contains(page, imported) || strings.Contains(page, first) == strings.Contains(page, second) {
		t.Fatal("expected exactly one filtered record")
	}
	focus := nativeConsoleRequest(t, srv, http.MethodGet, route+"?limit=50&view=focus", http.StatusOK)
	if !strings.Contains(focus, "表示中の記録 1件") || !strings.Contains(focus, "limit=50&amp;offset=1&amp;view=focus") {
		t.Fatal("focus must page by one while retaining the original page size")
	}
	page = nativeConsoleRequest(t, srv, http.MethodGet, route+"?cve=cve-2099-0001", http.StatusOK)
	for _, want := range []string{first, second, imported, html.EscapeString(nativeID), "example/service:1", "console-synthetic", "先頭との違い", "#events"} {
		if !strings.Contains(page, want) {
			t.Errorf("missing attribution %q", want)
		}
	}
	if strings.Contains(page, unrelated) {
		t.Fatal("advisory expanded beyond the requested CVE")
	}
	page = nativeConsoleRequest(t, srv, http.MethodGet, route+"?q=%3Cscript%3E", http.StatusOK)
	if !strings.Contains(page, "&lt;script&gt;") || !strings.Contains(page, "該当する記録はありません") {
		t.Fatal("empty results lost escaped filter")
	}
	for _, bad := range []string{"cve=GHSA-example", "limit=0", "limit=201", "offset=1000001", "q=a&q=b", "view=bad"} {
		nativeConsoleRequest(t, srv, http.MethodGet, route+"?"+bad, http.StatusBadRequest)
	}
	nativeConsoleRequest(t, srv, http.MethodHead, route, http.StatusOK)
	nativeConsoleRequest(t, srv, http.MethodPost, route, http.StatusMethodNotAllowed)

	ctx := context.Background()
	rows, total, err := db.QueryActionEvidence(ctx, store.FindingQuery{Source: "dependabot", CVEID: "CVE-2099-0001", Limit: 1, Offset: 1})
	if err != nil || total != 2 || len(rows) != 1 || !rows[0].Bound || rows[0].Coverage != model.IngestCoveragePartial || rows[0].RunID == "" {
		t.Fatalf("expected one bound observation from two records, got %d/%d, %v", len(rows), total, err)
	}
	if _, _, err := db.QueryActionEvidence(ctx, store.FindingQuery{Limit: 201}); err == nil {
		t.Fatal("unbounded store query accepted")
	}
	if before != nativeSnapshot(t, db) {
		t.Fatal("reading action evidence changed retained records")
	}
}

func TestFindingActionsRequireIdenticalBoundTargets(t *testing.T) {
	at := time.Date(2026, 11, 7, 18, 0, 0, 0, time.UTC)
	item := store.ActionEvidence{
		FindingView: store.FindingView{
			Finding: model.Finding{
				ID: "first", AssetID: "asset", Category: "vulnerability", VulnerabilityID: "CVE-2099-0001",
				PackageName: "example", PackageEcosystem: "npm", InstalledVersion: "1", FixedVersion: "2", FilePath: "app/lock",
				SourceStatus: model.SourceStatusActive, TriageStatus: model.TriageStatusNew, LastSeen: at,
			},
			AssetNativeID: "sha256:" + strings.Repeat("a", 64), AssetEnvironment: "test",
			Source: "recorded", SourceFindingID: "one",
		},
		ObservedAt: at, StartedAt: at.Add(-time.Hour), FinishedAt: at, RunID: "run", Scope: "test",
		Result: model.IngestResultSuccess, Coverage: model.IngestCoverageFull, Bound: true,
	}
	peer := item
	peer.ID, peer.SourceFindingID = "second", "two"
	page := buildFindingActions([]store.ActionEvidence{item, peer}, findingListState{}, at)
	if page.Candidates != 1 || len(page.Groups) != 1 || len(page.Groups[0].Rows) != 2 || page.Groups[0].Rows[1].ID != peer.ID {
		t.Fatal("identical targets must retain both original records in one group")
	}
	for _, tc := range []struct {
		name   string
		change func(*store.ActionEvidence)
		note   string
	}{
		{"asset", func(e *store.ActionEvidence) { e.AssetID = "another" }, ""},
		{"environment", func(e *store.ActionEvidence) { e.AssetEnvironment = "other" }, ""},
		{"version", func(e *store.ActionEvidence) { e.InstalledVersion = "0" }, ""},
		{"target version", func(e *store.ActionEvidence) { e.FixedVersion = "3" }, ""},
		{"package", func(e *store.ActionEvidence) { e.PackageEcosystem = "other" }, ""},
		{"path", func(e *store.ActionEvidence) { e.FilePath = "lib/lock" }, ""},
		{"missing version", func(e *store.ActionEvidence) { e.InstalledVersion = "unknown" }, "情報が不足"},
		{"digest", func(e *store.ActionEvidence) { e.AssetNativeID = "example/app" }, "リビジョン"},
		{"partial", func(e *store.ActionEvidence) { e.Coverage = model.IngestCoveragePartial }, "部分取得"},
		{"unbound", func(e *store.ActionEvidence) { e.Bound = false }, "収集記録との対応"},
		{"missing", func(e *store.ActionEvidence) { e.ObservedAt = time.Time{} }, "観測記録なし"},
		{"time", func(e *store.ActionEvidence) { e.ObservedAt = at.Add(-time.Minute) }, ""},
		{"future", func(e *store.ActionEvidence) { e.ObservedAt = at.Add(time.Minute) }, "収集時刻"},
		{"stale", func(e *store.ActionEvidence) { e.ObservedAt = at.Add(-8 * 24 * time.Hour) }, "古い観測"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			other := peer
			tc.change(&other)
			result := buildFindingActions([]store.ActionEvidence{item, other}, findingListState{}, at)
			if len(result.Groups) != 2 || !strings.Contains(result.Groups[1].Rows[0].Notes, tc.note) {
				t.Fatalf("expected separate records with note %q", tc.note)
			}
		})
	}
	peer.TriageStatus = model.TriageStatusRiskAccepted
	item.SourceStatus = model.SourceStatusResolved
	result := buildFindingActions([]store.ActionEvidence{item, peer}, findingListState{}, at)
	if result.Candidates != 0 || len(result.Groups) != 2 {
		t.Fatal("resolved and accepted records must remain visible outside update candidates")
	}
}

func TestActionRecordedPathRetainsAttribution(t *testing.T) {
	var item store.ActionEvidence
	item.Source, item.Category = "dependabot", "vulnerability"
	item.VulnerabilityID, item.PackageName, item.PackageEcosystem = "CVE-2099-0001", "demo", "npm"
	item.CanonicalKey = `["CVE-2099-0001","npm","demo","app/lock"]`
	other := item
	other.Source = "trivy"
	other.CanonicalKey = `["CVE-2099-0001","npm","demo","other/lock"]`
	if recordedActionPath(item) != "app/lock" || !strings.Contains(actionDifferences(item, other), "パス") {
		t.Fatal("lost path difference")
	}
	other.PackageName = "unrelated"
	if recordedActionPath(other) != "" {
		t.Fatal("path from another package")
	}
}
