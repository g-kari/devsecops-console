package web

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/config"
	"github.com/g-kari/dependabot-alert-notice/internal/control"
	"github.com/g-kari/dependabot-alert-notice/internal/store"
)

func savedInventoryPage(t *testing.T, s *Server, at time.Time) store.ConnectorCoveragePage {
	t.Helper()
	url := "/api/v2/connectors/coverage?source=dependabot&as_of=" + at.UTC().Format(time.RFC3339Nano)
	w := findingsAPIRequest(t, s, "GET", url, 200)
	var page store.ConnectorCoveragePage
	if err := json.Unmarshal(w.Body.Bytes(), &page); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(w.Body.String(), "private-") {
		t.Fatal("stored configuration leaked")
	}
	return page
}

func postInventoryForm(t *testing.T, s *Server, path, form string, status int) {
	t.Helper()
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(form+"&csrf_token=fixture"))
	r.AddCookie(&http.Cookie{Name: "csrf_token", Value: "fixture"})
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	s.Handler().ServeHTTP(w, r)
	if w.Code != status {
		t.Fatalf("%s got %d want %d", path, w.Code, status)
	}
}

func TestSavedInventoryFollowsSuccessfulSettingsRevisions(t *testing.T) {
	s, db := newFindingsAPITestServer(t)
	s.cfgPath = filepath.Join(t.TempDir(), "config.yaml")
	s.cfg.Targets = nil
	s.cfg.Slack.BotToken = "private-secret"
	at := time.Date(2026, 12, 17, 0, 0, 0, 0, time.UTC)
	s.consoleNow = func() time.Time { return at }
	postInventoryForm(t, s, "/settings/targets/add", "owner=team&repo=api", 303)
	first := at
	run, err := db.StartIngestRun(context.Background(), "dependabot", "team/api", at)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.FinishIngestRun(context.Background(), run.ID, "success", "full", "", at); err != nil {
		t.Fatal(err)
	}
	if p := savedInventoryPage(t, s, first.Add(-time.Nanosecond)); p.InventoryState != "unknown" || p.Total != 0 {
		t.Fatalf("retroactive targets: %+v", p)
	}
	p := savedInventoryPage(t, s, first)
	if p.Basis != "saved_settings" || p.Revision == nil || *p.Revision != 1 || p.ValidFrom == nil || !p.ValidFrom.Equal(at) || p.ValidUntil != nil || p.Total != 1 {
		t.Fatalf("first version: %+v", p)
	}
	if row := p.Items[0]; row.Subject != "unknown" || row.Status != "unknown" || row.Scope != "team/api" || row.LatestAttempt != nil || row.LastSuccess != nil {
		t.Fatalf("receipt wrongly attributed: %+v", row)
	}
	if g := p.Groups[0]; g.TargetDenominator == nil || *g.TargetDenominator != 1 || g.AssetDenominator != nil || g.VerifiedTargets != nil || g.CoverageRate != nil {
		t.Fatalf("unverified group %+v", g)
	}
	html := nativeConsoleRequest(t, s, "GET", "/integrations/inventory", 200)
	for _, want := range []string{"保存済みの監視設定", "収集主体", "収集率 不明", "team/api", "設定の版 1"} {
		if !strings.Contains(html, want) {
			t.Errorf("missing %q", want)
		}
	}
	for _, bad := range []string{"正常・検出ゼロ", "未取得", "private-", "0001-01-01", "9999-12-31"} {
		if strings.Contains(html, bad) {
			t.Errorf("incorrect display %q", bad)
		}
	}
	for i, tc := range []struct {
		path, form, state string
		total             int
	}{
		{"/settings/repositories/exclude", "owner=team&repo=api&revision=1", "known_empty", 0},
		{"/settings/repositories/include", "owner=team&repo=api&revision=2", "complete", 1},
		{"/settings/targets/add", "owner=team", "open", 2},
		{"/settings/targets/1/excludes/add", "repo=api", "open", 1},
		{"/settings/targets/1/delete", "", "complete", 1},
		{"/settings", "revision=6&fetch_min_severity=high", "complete", 1},
		{"/settings/targets/0/delete", "", "known_empty", 0},
	} {
		at = at.Add(time.Nanosecond)
		postInventoryForm(t, s, tc.path, tc.form, 303)
		p := savedInventoryPage(t, s, at)
		if p.Basis != "saved_settings" || p.Revision == nil || *p.Revision != uint64(i+2) || p.InventoryState != tc.state || p.Total != tc.total {
			t.Fatalf("%s got %+v", tc.path, p)
		}
		if tc.state == "open" && (p.Groups[0].TargetDenominator != nil || p.Items[0].Kind != "owner") {
			t.Fatalf("owner counted as asset: %+v", p)
		}
	}
	if p := savedInventoryPage(t, s, first); p.Total != 1 || p.ValidUntil == nil || !p.ValidUntil.Equal(first.Add(time.Nanosecond)) || p.Items[0].Scope != "team/api" {
		t.Fatalf("lost initial settings: %+v", p)
	}
	postInventoryForm(t, s, "/settings", "revision=1", 409)
	if p := savedInventoryPage(t, s, at); *p.Revision != 8 {
		t.Fatalf("stale save created a revision: %+v", p)
	}
}

func TestSavedInventoryIgnoresFailedSettingsAndDoesNotReuseUnconfirmedVersion(t *testing.T) {
	s := tuiServer(t)
	at := time.Date(2026, 12, 17, 1, 0, 0, 0, time.UTC)
	s.consoleNow = func() time.Time { return at }
	s.cfgPath = filepath.Join(t.TempDir(), "missing", "config.yaml")
	save := func(rev uint64, targets string, want int) {
		t.Helper()
		w := tuiRequest(t, s, "PUT", "/api/tui/config", control.Settings{Revision: rev, YAML: "targets: " + targets}, true)
		if w.Code != want {
			t.Fatalf("save status=%d want %d", w.Code, want)
		}
	}
	save(0, "[{owner: lost}]", 500)
	if p := savedInventoryPage(t, s, at); p.Basis != "current_settings" || p.Total != 0 {
		t.Fatalf("file write failed but saved targets: %+v", p)
	}
	s.cfgPath = filepath.Join(t.TempDir(), "config.yaml")
	save(0, "[{owner: team, repo: api}]", 200)
	if p := savedInventoryPage(t, s, at); p.Basis != "saved_settings" || p.Total != 1 {
		t.Fatalf("tui save %+v", p)
	}
	if p := savedInventoryPage(t, s, at.Add(time.Hour)); p.InventoryState != "unknown" || p.Total != 0 {
		t.Fatalf("future projected: %+v", p)
	}
	// A newly loaded file may have been replaced without incrementing the version.
	s.cfg.Targets = []config.Target{{Owner: "elsewhere", Repo: "replacement"}}
	if p := savedInventoryPage(t, s, at); p.InventoryState != "unknown" || p.Total != 0 {
		t.Fatalf("reused mismatched version: %+v", p)
	}
	// The file commit succeeds, but the unchanged clock prevents a second
	// timestamped event. Do not serve the stale first revision as current.
	save(1, "[{owner: prod, repo: second}]", 200)
	if p := savedInventoryPage(t, s, at); p.InventoryState != "unknown" || p.Total != 0 {
		t.Fatalf("failed append reused a stale revision: %+v", p)
	}
	at = at.Add(time.Minute)
	save(2, "[]", 200)
	if p := savedInventoryPage(t, s, at.Add(-time.Second)); p.InventoryState != "unknown" || p.Total != 0 {
		t.Fatalf("filled revision gap: %+v", p)
	}
	if p := savedInventoryPage(t, s, at); p.InventoryState != "known_empty" || p.Total != 0 || p.Basis != "saved_settings" {
		t.Fatalf("explicit empty settings: %+v", p)
	}
	at = at.Add(time.Minute)
	postInventoryForm(t, s, "/settings/rss/0/toggle", "revision=3", 303)
	if p := savedInventoryPage(t, s, at); p.InventoryState != "known_empty" || p.Revision == nil || *p.Revision != 4 || p.Total != 0 {
		t.Fatalf("RSS change lost the settings version: %+v", p)
	}
}
