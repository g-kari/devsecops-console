package web

import (
	"context"
	"html"
	"net/http"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/adapter"
	"github.com/g-kari/dependabot-alert-notice/internal/config"
	"github.com/g-kari/dependabot-alert-notice/internal/linear"
	"github.com/g-kari/dependabot-alert-notice/internal/model"
	"github.com/g-kari/dependabot-alert-notice/internal/store"
)

func TestFindingActionReferencesAndCountsAreScopedAndReadOnly(t *testing.T) {
	srv, db := newFindingsAPITestServer(t)
	ctx := t.Context()
	at := time.Date(2026, 11, 7, 18, 0, 0, 0, time.UTC)
	record := model.AlertRecord{Alert: model.Alert{
		Owner: "example", Repo: "service", Number: 1, CVEID: "CVE-2099-0001", State: "open",
		PackageName: "demo", PackageEcosystem: "npm", FixedIn: "2", PRNumber: 73, UpdatedAt: at,
		HTMLURL: "https://github.com/example/unrelated/pull/999", Summary: "not a link DEV-999",
	}, NotifiedAt: at}
	if _, err := db.SaveObservedWithError(ctx, &record); err != nil {
		t.Fatal(err)
	}
	source, err := adapter.NormalizeDependabot(record, "synthetic", at)
	if err != nil {
		t.Fatal(err)
	}
	id := source.Finding.ID
	d, err := db.GetFindingDetail(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	at = d.Finding.LastSeen
	srv.consoleNow = func() time.Time { return at.Add(8 * 24 * time.Hour) }
	const actor = "00000000-0000-4000-8000-000000000001"
	issue := linear.Issue{ID: "00000000-0000-4000-8000-000000000003", Team: linear.Team{ID: "00000000-0000-4000-8000-000000000002", Key: "DEV"}, Identifier: "DEV-42", URL: "https://linear.app/demo/issue/DEV-42/private"}
	issue.State.Name = "Done"
	if err := db.LinkLinear(ctx, d.Finding.Finding, issue, actor); err != nil {
		t.Fatal(err)
	}
	pending := linear.Team{ID: "00000000-0000-4000-8000-000000000004", Key: "WAIT"}
	if _, err := db.ReserveLinear(ctx, d.Finding.Finding, pending, actor, strings.Repeat("b", 64)); err != nil {
		t.Fatal(err)
	}
	if err := db.SaveFindingContext(ctx, store.FindingContext{FindingID: id, Environment: "prod", DeployedVersion: "2"}); err != nil {
		t.Fatal(err)
	}
	other := seedConsoleDependabot(t, db, "other", 1, "CVE-2099-0001")
	snapshot := func() []any {
		links, err := db.LinearLinks(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		contexts, err := db.FindingContexts(ctx, []string{id, other})
		if err != nil {
			t.Fatal(err)
		}
		return []any{nativeSnapshot(t, db), links, contexts}
	}
	before := snapshot()
	const path = "/findings/actions?source=dependabot&limit=1"
	seen := map[string]bool{}
	for _, suffix := range []string{"", "&offset=1"} {
		body := nativeConsoleRequest(t, srv, http.MethodGet, path+suffix, http.StatusOK)
		for _, want := range []string{"条件全体の更新候補 1件", "記録 全2件", "表示中の記録 1件", "解消数", "部分取得", "#audit\">観測の根拠"} {
			if !strings.Contains(body, want) {
				t.Errorf("%q missing %q", suffix, want)
			}
		}
		if strings.Contains(body, id) {
			seen[id] = true
			for _, want := range []string{"このページの更新候補 1件", "DEV-42", "#linear", "example/service#73", "手入力　prod", "記録版 不明", "古い観測", d.Observations[0].ID} {
				if !strings.Contains(body, want) {
					t.Errorf("missing stored evidence %q", want)
				}
			}
		} else {
			seen[other] = strings.Contains(body, other)
			if strings.Contains(body, "DEV-42") || strings.Contains(body, "#73") || !strings.Contains(body, "修正版の記録なし") || !strings.Contains(body, "このページの更新候補 0件") {
				t.Error("references crossed assets or missing version counted")
			}
		}
		for _, bad := range []string{"DEV-999", "/pull/999", "linear.app", pending.ID, pending.Key, d.Observations[0].Fingerprint} {
			if strings.Contains(body, bad) {
				t.Errorf("exposed %q", bad)
			}
		}
	}
	if !seen[id] || !seen[other] {
		t.Fatal("pagination skipped a record")
	}
	empty := nativeConsoleRequest(t, srv, http.MethodGet, path+"&offset=10&q=demo", http.StatusOK)
	if !strings.Contains(empty, "条件全体の更新候補 1件") || !strings.Contains(empty, "記録 全1件") || !strings.Contains(empty, "offset=0&amp;q=demo&amp;source=dependabot") {
		t.Error("empty page lost filtered totals or reset link")
	}
	if !reflect.DeepEqual(before, snapshot()) {
		t.Fatal("reading changed evidence, references or manual entries")
	}
	record.Alert.PRNumber = 88
	run, err := db.StartIngestRun(ctx, "dependabot", "example", at.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if err := db.ObserveDependabot(ctx, record.Alert, run.ID, at.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	body := nativeConsoleRequest(t, srv, http.MethodGet, path+"&q=demo", http.StatusOK)
	if strings.Contains(body, "#73") || strings.Contains(body, "#88") || !strings.Contains(body, "PR 未確認") {
		t.Fatal("unverified legacy PR was attributed to a different observation")
	}
}

func TestFindingActionLinkTargets(t *testing.T) {
	srv, db := newFindingsAPITestServer(t)
	const cve = "CVE-2099-0001"
	repos := map[int]string{1: "service", 2: "other"}
	ids := map[int]string{}
	for number, repo := range repos {
		ids[number] = seedConsoleDependabot(t, db, repo, number, cve)
	}
	body := nativeConsoleRequest(t, srv, http.MethodGet, "/findings/actions", http.StatusOK)
	if strings.Count(body, `href="/findings/actions?cve=`+cve+`">同じ CVE の全資産<span class="assistive">　`+cve+`</span></a>`) != len(ids) {
		t.Fatal("CVE links must name their shared target")
	}
	for number, id := range ids {
		repo := repos[number]
		for label, fragment := range map[string]string{"詳細": "", "観測の根拠": "#audit", "対応履歴": "#events"} {
			context := label + `<span class="assistive">　example/` + repo + "　" + cve + "　dependabot　アラート " + strconv.Itoa(number) + "</span></a>"
			before, _, found := strings.Cut(body, context)
			start := strings.LastIndex(before, `<a href="`)
			if !found || start < 0 || !strings.HasPrefix(before[start:], `<a href="/findings/`+id+"?list=") ||
				strings.Contains(before[start:], "#") != (fragment != "") || !strings.HasSuffix(before, fragment+`">`) {
				t.Errorf("missing or mismatched %s link for %s", label, repo)
			}
		}
	}
}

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
	const queue = "/findings?limit=1&offset=1&source=dependabot"
	const board = "/findings/actions?limit=1&offset=0&queue_offset=1&source=dependabot"
	if !strings.Contains(nativeConsoleRequest(t, srv, http.MethodGet, queue, http.StatusOK), html.EscapeString(board)) {
		t.Fatal("used a raw finding offset to select a grouped card")
	}
	page = nativeConsoleRequest(t, srv, http.MethodGet, board, http.StatusOK)
	if !strings.Contains(page, html.EscapeString(queue)) || !strings.Contains(page, "offset=1&amp;queue_offset=1&amp;source=dependabot") {
		t.Fatal("lost the queue position or confused queue and card paging")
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
	for _, bad := range []string{"cve=GHSA-example", "limit=0", "limit=201", "offset=1000001", "queue_offset=1000001", "queue_offset=1&queue_offset=2", "queue_offset=", "q=a&q=b", "view=bad"} {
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
	page := buildFindingActions(store.ActionBoard{Items: []store.ActionEvidence{item, peer}}, findingListState{}, at)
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
		{"ambiguous", func(e *store.ActionEvidence) { e.Ambiguous = true }, "同時刻の観測"},
		{"missing", func(e *store.ActionEvidence) { e.ObservedAt = time.Time{} }, "観測記録なし"},
		{"time", func(e *store.ActionEvidence) { e.ObservedAt = at.Add(-time.Minute) }, ""},
		{"future", func(e *store.ActionEvidence) { e.ObservedAt = at.Add(time.Minute) }, "収集時刻"},
		{"stale", func(e *store.ActionEvidence) { e.ObservedAt = at.Add(-8 * 24 * time.Hour) }, "古い観測"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			other := peer
			tc.change(&other)
			result := buildFindingActions(store.ActionBoard{Items: []store.ActionEvidence{item, other}}, findingListState{}, at)
			if len(result.Groups) != 2 || !strings.Contains(result.Groups[1].Rows[0].Notes, tc.note) {
				t.Fatalf("expected separate records with note %q", tc.note)
			}
		})
	}
	peer.TriageStatus = model.TriageStatusRiskAccepted
	item.SourceStatus = model.SourceStatusResolved
	result := buildFindingActions(store.ActionBoard{Items: []store.ActionEvidence{item, peer}}, findingListState{}, at)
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

func TestFindingActionDeploymentLinksIdentifyDependabotAlert(t *testing.T) {
	srv, db := newFindingsAPITestServer(t)
	ids := map[int]string{}
	for _, number := range []int{41, 42} {
		ids[number] = seedConsoleDependabot(t, db, "portal", number, "CVE-2099-0001")
	}
	for i, label := range []string{"環境を確認・入力", "配備情報を編集・追加"} {
		if i == 1 {
			for _, id := range ids {
				if err := db.SaveFindingContext(t.Context(), store.FindingContext{FindingID: id, Environment: "prod"}); err != nil {
					t.Fatal(err)
				}
			}
		}
		body := nativeConsoleRequest(t, srv, http.MethodGet, "/findings/actions", http.StatusOK)
		for number, id := range ids {
			_, tail, found := strings.Cut(body, `id="action-`+id+`"`)
			row, _, closed := strings.Cut(tail, "</article>")
			alert := "アラート " + strconv.Itoa(number)
			if !found || !closed || !strings.Contains(row, "dependabot · "+alert+"</p>") {
				t.Errorf("%s: missing visible %s in row %s", label, alert, id)
			}
			want := `class="deployment-edit" href="/settings/finding-context/` + id +
				`?list=limit%3D50%26offset%3D0&amp;panel=actions">` + label +
				`<span class="assistive">　example/portal　CVE-2099-0001　dependabot　` + alert + "</span></a>"
			if !strings.Contains(row, want) {
				t.Errorf("row %s: want %s", id, want)
			}
		}
	}
}

func TestFindingActionLinksIdentifyTrivyAssetType(t *testing.T) {
	srv, db := newFindingsAPITestServer(t)
	ids := sameNativeAssets(t, db)
	page, err := db.QueryFindingsPage(t.Context(), store.FindingQuery{Limit: 2})
	if err != nil || len(page.Items) != len(ids) {
		t.Fatalf("expected both Trivy findings, got %d: %v", len(page.Items), err)
	}
	for _, route := range []string{"/findings/actions", "/findings/actions?cve=CVE-2099-0001"} {
		body := nativeConsoleRequest(t, srv, http.MethodGet, route, http.StatusOK)
		for _, item := range page.Items {
			_, tail, found := strings.Cut(body, `id="action-`+item.ID+`"`)
			row, _, closed := strings.Cut(tail, "</article>")
			if !found || !closed || !strings.Contains(row, "trivy · "+item.AssetType+"</p>") {
				t.Errorf("%s: expected visible Trivy type %s for %s", route, item.AssetType, item.ID)
			}
			for _, marker := range []string{
				`href="/assets/` + ids[item.AssetType] + `"`, `href="/settings/finding-context/` + item.ID + `?`,
				`">詳細`, `#audit">観測の根拠`, `#events">対応履歴`,
			} {
				_, link, ok := strings.Cut(row, marker)
				label, _, end := strings.Cut(link, "</a>")
				if !ok || !end || strings.Count(label, "種別 "+item.AssetType) != 1 {
					t.Errorf("%s: %s should identify %s once", route, marker, item.AssetType)
				}
			}
		}
	}
}

func TestFindingActionLinksIdentifyRepositoryOwner(t *testing.T) {
	srv, db := newFindingsAPITestServer(t)
	ctx := t.Context()
	at := time.Date(2026, 11, 7, 18, 0, 0, 0, time.UTC)
	srv.cfg.Targets = []config.Target{{Owner: "alpha"}, {Owner: "beta"}}
	owners := map[string]string{}
	for _, owner := range []string{"alpha", "beta"} {
		record := model.AlertRecord{Alert: model.Alert{
			Owner: owner, Repo: "same", Number: 42, CVEID: "CVE-2099-0001", State: "open",
			PackageName: "demo", PackageEcosystem: "npm", FixedIn: "2", UpdatedAt: at,
		}}
		if _, err := db.SaveObservedWithError(ctx, &record); err != nil {
			t.Fatal(err)
		}
		source, err := adapter.NormalizeDependabot(record, "synthetic", at)
		if err != nil {
			t.Fatal(err)
		}
		owners[source.Finding.ID] = owner
		issue := linear.Issue{ID: "00000000-0000-4000-8000-000000000003", Team: linear.Team{ID: "00000000-0000-4000-8000-000000000002", Key: "DEV"}, Identifier: "DEV-42", URL: "https://linear.app/demo/issue/DEV-42"}
		issue.State.Name = "Done"
		d, err := db.GetFindingDetail(ctx, source.Finding.ID)
		if err != nil {
			t.Fatal(err)
		}
		if err := db.LinkLinear(ctx, d.Finding.Finding, issue, "00000000-0000-4000-8000-000000000001"); err != nil {
			t.Fatal(err)
		}
	}
	body := nativeConsoleRequest(t, srv, http.MethodGet, "/findings/actions", http.StatusOK)
	for id, owner := range owners {
		_, tail, found := strings.Cut(body, `id="action-`+id+`"`)
		row, _, closed := strings.Cut(tail, "</article>")
		if !found || !closed {
			t.Fatalf("missing article for %s", owner)
		}
		for _, marker := range []string{`class="deployment-edit"`, `#linear">DEV-42`} {
			_, link, ok := strings.Cut(row, marker)
			label, _, end := strings.Cut(link, "</a>")
			if !ok || !end || !strings.Contains(label, `<span class="assistive">　`+owner+"/same　") {
				t.Errorf("%s missing repository context for %s: %q", marker, owner, label)
			}
		}
	}
}
