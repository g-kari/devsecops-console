package web

import (
	"context"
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

func TestConfiguredCoverageLatestExactAttemptsAndReview(t *testing.T) {
	srv, db := newFindingsAPITestServer(t)
	at := time.Date(2026, 12, 15, 10, 11, 12, 0, time.UTC)
	srv.consoleNow = func() time.Time { return at }
	srv.cfg.ConfigRevision = 17
	srv.cfg.PollInterval = time.Hour
	srv.cfg.Slack.BotToken = "private-setting"
	srv.cfg.Targets = []config.Target{{Owner: "team", Excludes: []string{"hidden"}}}
	for _, name := range []string{"full", "partial", "partial", "failed", "future", "running", "missing", "hidden", "Case", "case", "old", "limited"} {
		srv.cfg.Targets = append(srv.cfg.Targets, config.Target{Owner: "team", Repo: name})
	}
	ctx := context.Background()
	record := func(scope, result, coverage string, when time.Time) {
		t.Helper()
		run, err := db.StartIngestRun(ctx, "dependabot", scope, when)
		if err != nil {
			t.Fatal(err)
		}
		if result != "running" {
			if err := db.FinishIngestRun(ctx, run.ID, result, coverage, "private_code", when); err != nil {
				t.Fatal(err)
			}
		}
	}
	record("team", "success", "full", at)
	record("team/hidden", "success", "full", at)
	record("team/Case", "success", "full", at)
	record("TEAM/missing", "success", "full", at)
	record("team/full", "success", "full", at.Add(-time.Hour))
	record("team/old", "success", "full", at.Add(-time.Hour).Add(-time.Nanosecond))
	record("team/partial", "partial", "unknown", at)
	record("team/limited", "success", "partial", at)
	record("team/failed", "success", "full", at.Add(-time.Minute))
	record("team/failed", "failed", "unknown", at)
	record("team/running", "running", "unknown", at)
	record("team/future", "success", "full", at.Add(time.Nanosecond))
	before := nativeSnapshot(t, db)
	body := nativeConsoleRequest(t, srv, http.MethodGet, configuredCoveragePath, http.StatusOK)
	for _, want := range []string{"個別指定 9 件", "要確認 8 件", "設定の版 17", "配下の全リポジトリ数は不明", "scope=team%2Ffailed", "source=dependabot"} {
		if !strings.Contains(body, want) {
			t.Errorf("missing coverage indicator %q", want)
		}
	}
	for _, bad := range []string{"team/hidden", "TEAM/missing", "private_code", "private-setting", "正常な0件", "収集率 100%"} {
		if strings.Contains(body, bad) {
			t.Errorf("unexpected disclosure or unsupported claim %q", bad)
		}
	}
	for repo, label := range map[string]string{
		"full": "全範囲の成功記録", "old": "古い記録", "failed": "取得失敗", "future": "時刻を確認",
		"running": "完了記録なし", "missing": "記録なし", "case": "表記の重複", "partial": "一部取得", "limited": "一部取得",
	} {
		_, tail, found := strings.Cut(body, "<h3>team/"+repo+"</h3>")
		row, _, closed := strings.Cut(tail, "</li>")
		if !found || !closed || !strings.Contains(row, label) {
			t.Errorf("expected %s for team/%s, got %q", label, repo, row)
		}
		if strings.Contains(row, "古い記録") != (repo == "old") {
			t.Errorf("age boundary wrong for team/%s", repo)
		}
		if repo != "full" && repo != "old" && strings.Contains(row, "全範囲の成功記録") {
			t.Errorf("unrelated success attributed to team/%s", repo)
		}
	}
	review := nativeConsoleRequest(t, srv, http.MethodGet, configuredCoveragePath+"?review=1", http.StatusOK)
	if strings.Contains(review, "team/full") || !strings.Contains(review, "team/old") || !strings.Contains(review, "すべて表示") {
		t.Fatal("review filter did not separate stale and recent full receipts")
	}
	nativeConsoleRequest(t, srv, http.MethodHead, configuredCoveragePath, http.StatusOK)
	if nativeSnapshot(t, db) != before {
		t.Fatal("coverage page changed retained data")
	}
}

func TestConfiguredCoverageEmptyHistoryAndUnavailableHistory(t *testing.T) {
	srv, _ := newFindingsAPITestServer(t)
	srv.cfg.Targets = nil
	body := nativeConsoleRequest(t, srv, http.MethodGet, configuredCoveragePath, http.StatusOK)
	if !strings.Contains(body, "個別指定の対象はありません") || strings.Contains(body, "オーナー単位の設定があります") {
		t.Fatal("empty inventory was confused with unknown owner scope")
	}
	srv.cfg.Targets = []config.Target{{Owner: "example", Repo: "one"}}
	body = nativeConsoleRequest(t, srv, http.MethodGet, configuredCoveragePath, http.StatusOK)
	if !strings.Contains(body, "記録なし") || !strings.Contains(body, "収集間隔が未設定") {
		t.Fatal("missing record or unknown polling interval not shown")
	}
	closed := store.New()
	if err := closed.Close(); err != nil {
		t.Fatal(err)
	}
	srv.store = closed
	body = nativeConsoleRequest(t, srv, http.MethodGet, configuredCoveragePath, http.StatusOK)
	if !strings.Contains(body, "収集記録を読み取れません") || !strings.Contains(body, "example/one") ||
		!strings.Contains(body, "確認不可") || strings.Contains(body, "記録なし") || strings.Contains(body, "database is closed") {
		t.Fatal("unavailable history was exposed or counted as missing")
	}
	srv.cfg.Targets[0].Owner = "invalid_private_owner"
	body = nativeConsoleRequest(t, srv, http.MethodGet, configuredCoveragePath, http.StatusInternalServerError)
	if strings.Contains(body, "invalid_private_owner") || strings.Contains(body, "個別指定の対象はありません") {
		t.Fatal("invalid settings were disclosed or presented as empty inventory")
	}
}

func TestConfiguredCoverageBoundedPaginationAndValidation(t *testing.T) {
	srv, _ := newFindingsAPITestServer(t)
	srv.cfg.Targets = nil
	for i := range 251 {
		srv.cfg.Targets = append(srv.cfg.Targets, config.Target{Owner: "o", Repo: fmt.Sprintf("r%03d", i)})
	}
	at := time.Date(2026, 12, 15, 10, 11, 12, 0, time.UTC)
	srv.consoleNow = func() time.Time { return at }
	body := nativeConsoleRequest(t, srv, http.MethodGet, configuredCoveragePath+"?review=1&limit=2", http.StatusOK)
	if !strings.Contains(body, "上限（250件）") || !strings.Contains(body, "o/r001") ||
		strings.Contains(body, "o/r002") || strings.Contains(body, "記録なし") {
		t.Fatal("over-budget read disclosed a partial history or ignored pagination")
	}
	_, tail, _ := strings.Cut(body, "rel=\"next\" href=\"")
	href, _, _ := strings.Cut(tail, "\"")
	link, err := url.Parse(html.UnescapeString(href))
	if err != nil || link.Path != configuredCoveragePath || link.Query().Get("offset") != "2" ||
		link.Query().Get("review") != "1" || link.Query().Get("as_of") != nativeFindingTime(at) {
		t.Fatalf("invalid next page link %q", href)
	}
	next := nativeConsoleRequest(t, srv, http.MethodGet, link.String(), http.StatusOK)
	if !strings.Contains(next, "o/r002") || strings.Contains(next, "o/r004") || !strings.Contains(next, "rel=\"prev\"") {
		t.Fatal("next page lost the page size or navigation")
	}
	for _, raw := range []string{"scope=o/r000", "source=trivy", "as_of=invalid", "as_of=", "review=0", "review=1&review=1", "limit=201", "offset=-1"} {
		nativeConsoleRequest(t, srv, http.MethodGet, configuredCoveragePath+"?"+raw, http.StatusBadRequest)
	}
	nativeConsoleRequest(t, srv, http.MethodPost, configuredCoveragePath, http.StatusMethodNotAllowed)
}
