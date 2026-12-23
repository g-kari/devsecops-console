package web

import (
	"context"
	"encoding/json"
	"fmt"
	"html"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/config"
	"github.com/g-kari/dependabot-alert-notice/internal/store"
)

const coverageClock = "2026-12-17T01:00:00Z"

func syntheticCoverageServer(t *testing.T) (*Server, *store.Store) {
	t.Helper()
	s, db := newFindingsAPITestServer(t)
	at := time.Date(2026, 12, 17, 1, 0, 0, 0, time.UTC)
	s.consoleNow = func() time.Time { return at }
	inv := store.ConnectorInventory{Source: "dependabot", Revision: 12, ValidFrom: at.Add(-time.Hour), ValidUntil: at.Add(time.Hour), State: "complete"}
	for _, name := range []string{"api", "batch", "console", "jobs", "tools"} {
		inv.Targets = append(inv.Targets, store.ConnectorTarget{Kind: "repository", Subject: "10000000-0000-4000-8000-000000000001", Scope: "example/" + name})
	}
	ctx := context.Background()
	if err := db.SaveConnectorInventory(ctx, inv); err != nil {
		t.Fatal(err)
	}
	for i, r := range []struct {
		result, coverage string
		denied           bool
		count            *int
	}{
		{"success", "full", false, new(0)}, {"failed", "unknown", true, nil}, {"partial", "partial", false, nil}, {"failed", "unknown", false, nil},
	} {
		target := inv.Targets[i]
		run, err := db.StartIngestRun(ctx, inv.Source, target.Scope, at.Add(-time.Minute))
		if err != nil {
			t.Fatal(err)
		}
		if err := db.FinishIngestRun(ctx, run.ID, r.result, r.coverage, "private_error", at); err != nil {
			t.Fatal(err)
		}
		if err := db.RecordConnectorEvidence(ctx, store.ConnectorEvidence{RunID: run.ID, Source: inv.Source, Revision: inv.Revision, Target: target, PermissionDenied: r.denied, ResultCount: r.count}); err != nil {
			t.Fatal(err)
		}
	}
	return s, db
}

func TestConnectorCoverageReadOnlyContractAndNavigation(t *testing.T) {
	s, db := syntheticCoverageServer(t)
	before := nativeSnapshot(t, db)
	api := "/api/v2/connectors/coverage"
	path := "/integrations/inventory"
	query := "?as_of=" + coverageClock + "&source=dependabot"
	integrations := nativeConsoleRequest(t, s, "GET", "/integrations?as_of="+coverageClock+"&source=trivy", 200)
	_, link, found := strings.Cut(html.UnescapeString(integrations), `href="/integrations/inventory?`)
	raw, _, _ := strings.Cut(link, `"`)
	params, err := url.ParseQuery(raw)
	if !found || err != nil || params.Get("source") != "trivy" || params.Get("as_of") != coverageClock {
		t.Fatalf("inventory link lost selected source or clock: %q", raw)
	}
	w := findingsAPIRequest(t, s, http.MethodGet, api+query+"&limit=2&offset=2", 200)
	assertFindingsJSON(t, w)
	var p store.ConnectorCoveragePage
	if err := json.Unmarshal(w.Body.Bytes(), &p); err != nil || p.Total != 5 || len(p.Items) != 2 || p.Items[0].Status != "partial" || *p.Groups[0].CoverageRate != 0.2 {
		t.Fatalf("coverage response: %v %s", err, w.Body)
	}
	if strings.Contains(w.Body.String(), "private") {
		t.Error("API leaked private data")
	}
	body := nativeConsoleRequest(t, s, http.MethodGet, path+query, 200)
	for _, want := range []string{"設定対象台帳", "正常・検出ゼロ", "権限不足", "一部取得", "取得失敗", "未取得", "example/tools", "20%", "設定の版 12", "最後の成功"} {
		if !strings.Contains(body, want) {
			t.Errorf("missing %q", want)
		}
	}
	if strings.Contains(body, "private") {
		t.Error("HTML leaked private data")
	}
	page := nativeConsoleRequest(t, s, http.MethodGet, path+query+"&limit=2", 200)
	_, tail, ok := strings.Cut(page, `rel="next" href="`)
	href, _, _ := strings.Cut(tail, `"`)
	if !ok || !strings.Contains(href, "source=dependabot") || !strings.Contains(href, "as_of=") || !strings.Contains(href, "offset=2") {
		t.Fatalf("next=%s", href)
	}
	next := nativeConsoleRequest(t, s, http.MethodGet, html.UnescapeString(href), 200)
	if !strings.Contains(next, "example/console") || strings.Contains(next, "example/api") || !strings.Contains(next, "20%") {
		t.Error("lost paging or coverage")
	}
	for _, method := range []string{"POST", "PUT", "DELETE", "PATCH", "TRACE", "OPTIONS", "CONNECT"} {
		w := findingsAPIRequest(t, s, method, api+query, 405)
		if w.Header().Get("Allow") != "GET, HEAD" {
			t.Errorf("allow for %s: %v", method, w.Header())
		}
	}
	for _, bad := range []string{"", "?source=dependabot", query + "&limit=201", query + "&scope=", query + "&source=trivy", query + "&unexpected=secret", "?source=oops&as_of=" + coverageClock, "?source=trivy&as_of=2026-01-01T00:00:00%2B24:00"} {
		w := findingsAPIRequest(t, s, http.MethodGet, api+bad, 400)
		if !strings.Contains(w.Body.String(), "invalid_query") || strings.Contains(w.Body.String(), "secret") {
			t.Errorf("bad query response: %s", w.Body)
		}
	}
	nativeConsoleRequest(t, s, http.MethodHead, path, 200)
	nativeConsoleRequest(t, s, http.MethodGet, path+query+"&as_of=bad", 400)
	nativeConsoleRequest(t, s, http.MethodPost, path, 405)
	for _, later := range []string{"2026-12-17T02:00:00Z", "2026-12-16T23:59:59Z"} {
		page := nativeConsoleRequest(t, s, http.MethodGet, path+"?source=dependabot&as_of="+later, 200)
		if !strings.Contains(page, "設定不明") || strings.Contains(page, "現在の監視設定") || strings.Contains(page, "example/api") {
			t.Fatalf("filled a history gap at %s", later)
		}
	}
	findingsAPIRequest(t, s, http.MethodHead, api+query, 200)
	if nativeSnapshot(t, db) != before {
		t.Fatal("coverage read changed the store")
	}
	for _, v := range []string{"v1", "v2"} {
		old := decodeConnectorStatusVersionedPage(t, s, "/api/"+v+"/connectors/status"+query)
		if old.Total != 4 || old.Boundary.ConfiguredScopes != nil {
			t.Fatalf("changed %s status boundary: %+v", v, old)
		}
	}
}

func TestConnectorCoverageCurrentSettingsAreUnverifiedAndSeparateFromHistory(t *testing.T) {
	srv, db := newFindingsAPITestServer(t)
	srv.cfg.ConfigRevision = 7
	srv.cfg.Slack.BotToken = "private-setting"
	srv.cfg.Targets = []config.Target{{Owner: "team", Excludes: []string{"hidden"}}, {Owner: "team", Repo: "hidden"}, {Owner: "team", Repo: "app"}}
	run, err := db.StartIngestRun(context.Background(), "dependabot", "team/app", time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	api := "/api/v2/connectors/coverage?as_of=" + coverageClock + "&source="
	body := findingsAPIRequest(t, srv, "GET", api+"dependabot", 200).Body.String()
	for _, want := range []string{`"basis":"current_settings"`, `"scope":"team/app"`, `"target_kind":"owner"`, `"valid_from":null`, `"latest_attempt":null`, `"coverage_rate":null`} {
		if !strings.Contains(body, want) {
			t.Errorf("missing %s in %s", want, body)
		}
	}
	for _, bad := range []string{"private-setting", "hidden", run.ID, "success_zero"} {
		if strings.Contains(body, bad) {
			t.Errorf("unexpected %s", bad)
		}
	}
	for _, tc := range []struct {
		targets []config.Target
		state   string
	}{{nil, "not_configured"}, {[]config.Target{}, "known_empty"}} {
		srv.cfg.Targets = tc.targets
		if b := findingsAPIRequest(t, srv, "GET", api+"dependabot", 200).Body.String(); !strings.Contains(b, `"inventory_state":"`+tc.state+`"`) {
			t.Errorf("state %s: %s", tc.state, b)
		}
	}
	for _, source := range []string{"trivy", "epss_feed", "kev_offline"} {
		if b := findingsAPIRequest(t, srv, "GET", api+source, 200).Body.String(); !strings.Contains(b, `"inventory_state":"unknown"`) || !strings.Contains(b, `"items":[]`) {
			t.Errorf("%s assumed configured: %s", source, b)
		}
	}
}

func TestInventorySummaryUsesWholeMonitoredSnapshot(t *testing.T) {
	s, _ := syntheticCoverageServer(t)
	s.cfg.Targets = []config.Target{{Owner: "example", Excludes: []string{"jobs"}}}
	body := nativeConsoleRequest(t, s, "GET", "/integrations/inventory?source=dependabot&as_of="+coverageClock+"&limit=1&offset=1", 200)
	if !strings.Contains(body, "対象4 ／ 確認成功1（うち0件確認1） ／ 権限不足1 ／ 未取得1 ／ 部分成功1 ／ 失敗0") || strings.Contains(body, "private_error") {
		t.Error("wrong monitored totals")
	}
	for _, path := range []string{"/integrations/inventory", "/api/v2/connectors/coverage"} {
		w := findingsAPIRequest(t, s, "GET", path+"?source=dependabot&as_of="+coverageClock, 200)
		if strings.Contains(w.Body.String(), "example/jobs") || !strings.Contains(w.Body.String(), "example/api") {
			t.Errorf("explicit exclusion not applied on %s", path)
		}
	}
	body = nativeConsoleRequest(t, s, "GET", "/integrations/inventory?source=dependabot&as_of=2026-12-17T02:00:00Z", 200)
	if !strings.Contains(body, "台帳の期限切れ") {
		t.Error("expired inventory was not distinguished")
	}
}

func TestTwentyMonitoredTargetsBeforePaging(t *testing.T) {
	srv, db := newFindingsAPITestServer(t)
	ctx := context.Background()
	at := time.Date(2026, 12, 17, 1, 0, 0, 0, time.UTC)
	inv := store.ConnectorInventory{Source: "dependabot", Revision: 1, ValidFrom: at.Add(-time.Hour), ValidUntil: at.Add(time.Hour), State: "complete"}
	for i := range 21 {
		inv.Targets = append(inv.Targets, store.ConnectorTarget{Kind: "repository", Subject: "10000000-0000-4000-8000-000000000001", Scope: fmt.Sprintf("org/r%d", i)})
	}
	if err := db.SaveConnectorInventory(ctx, inv); err != nil {
		t.Fatal(err)
	}
	for i, target := range inv.Targets {
		if i == 19 {
			continue
		}
		run, err := db.StartIngestRun(ctx, inv.Source, target.Scope, at.Add(-time.Second))
		if err != nil {
			t.Fatal(err)
		}
		result, extent, count := "success", "full", new(0)
		if i == 18 {
			result, extent, count = "failed", "unknown", nil
		}
		if err := db.FinishIngestRun(ctx, run.ID, result, extent, "private_reason", at); err != nil {
			t.Fatal(err)
		}
		if err := db.RecordConnectorEvidence(ctx, store.ConnectorEvidence{Source: inv.Source, Revision: 1, Target: target, RunID: run.ID, PermissionDenied: i == 18, ResultCount: count}); err != nil {
			t.Fatal(err)
		}
	}

	srv.cfg.Targets = []config.Target{{Owner: "org", Excludes: []string{"r20"}}}
	body := nativeConsoleRequest(t, srv, "GET", "/integrations/inventory?source=dependabot&as_of="+coverageClock+"&limit=1", 200)
	if !strings.Contains(body, "対象20 ／ 確認成功18（うち0件確認18） ／ 権限不足1 ／ 未取得1") || strings.Contains(body, "private_reason") {
		t.Fatal("unexpected monitoring summary")
	}
}

func TestInventorySummaryIndependentOfDependabotSettings(t *testing.T) {
	for _, source := range []string{"github_code_scanning", "github_secret_scanning"} {
		t.Run(source, func(t *testing.T) {
			s, db := newFindingsAPITestServer(t)
			at := time.Date(2026, 12, 17, 1, 0, 0, 0, time.UTC)
			s.consoleNow = func() time.Time { return at }
			s.cfg.Targets = []config.Target{{Owner: "example", Repo: "api"}}
			inv := store.ConnectorInventory{Source: source, Revision: 12, ValidFrom: at.Add(-time.Hour), ValidUntil: at.Add(time.Hour), State: "complete", Targets: []store.ConnectorTarget{
				{Kind: "repository", Subject: "10000000-0000-4000-8000-000000000001", Scope: "example/api"},
				{Kind: "repository", Subject: "10000000-0000-4000-8000-000000000001", Scope: "example/other"},
			}}
			ctx := context.Background()
			if err := db.SaveConnectorInventory(ctx, inv); err != nil {
				t.Fatal(err)
			}
			run, err := db.StartIngestRun(ctx, inv.Source, inv.Targets[0].Scope, at.Add(-time.Minute))
			if err != nil {
				t.Fatal(err)
			}
			if err := db.FinishIngestRun(ctx, run.ID, "success", "full", "", at); err != nil {
				t.Fatal(err)
			}
			if err := db.RecordConnectorEvidence(ctx, store.ConnectorEvidence{Source: inv.Source, Revision: inv.Revision, Target: inv.Targets[0], RunID: run.ID, ResultCount: new(0)}); err != nil {
				t.Fatal(err)
			}
			query := "?source=" + source + "&as_of=" + coverageClock + "&limit=1"
			raw := findingsAPIRequest(t, s, "GET", "/api/v2/connectors/coverage"+query, 200)
			var page store.ConnectorCoveragePage
			if err := json.Unmarshal(raw.Body.Bytes(), &page); err != nil || page.Total != 2 {
				t.Fatalf("inventory=%v %v", page.Total, err)
			}
			body := nativeConsoleRequest(t, s, "GET", "/integrations/inventory"+query, 200)
			if !strings.Contains(body, "対象2 ／ 確認成功1（うち0件確認1） ／ 権限不足0 ／ 未取得1") {
				t.Fatal("summary must reflect independent recorded inventory, not Dependabot scope")
			}
		})
	}
}
