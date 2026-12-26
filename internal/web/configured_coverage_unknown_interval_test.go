package web

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/config"
	"github.com/g-kari/dependabot-alert-notice/internal/webauth"
)

func TestConfiguredCoverageReviewRetainsFullReceiptsWhenIntervalUnknown(t *testing.T) {
	for _, tc := range []struct {
		name     string
		interval time.Duration
		unknown  bool
	}{
		{"unset", 0, true},
		{"negative_legacy", -time.Minute, true},
		{"known", time.Hour, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, db := newFindingsAPITestServer(t)
			at := time.Date(2026, 12, 15, 10, 11, 12, 0, time.UTC)
			srv.consoleNow = func() time.Time { return at }
			srv.cfg.PollInterval = tc.interval
			srv.cfg.ConfigRevision = 17
			srv.cfg.Targets = []config.Target{
				{Owner: "fixture", Repo: "boundary"},
				{Owner: "fixture", Repo: "older"},
				{Owner: "fixture", Repo: "failed"},
				{Owner: "fixture", Repo: "missing"},
			}
			record := func(repo, result, coverage string, when time.Time) {
				t.Helper()
				run, err := db.StartIngestRun(t.Context(), "dependabot", "fixture/"+repo, when)
				if err != nil {
					t.Fatal(err)
				}
				if err := db.FinishIngestRun(t.Context(), run.ID, result, coverage, "", when); err != nil {
					t.Fatal(err)
				}
			}
			record("boundary", "success", "full", at.Add(-time.Hour))
			record("older", "success", "full", at.Add(-time.Hour).Add(-time.Nanosecond))
			record("failed", "failed", "unknown", at)
			before := nativeSnapshot(t, db)
			all := nativeConsoleRequest(t, srv, http.MethodGet, configuredCoveragePath, http.StatusOK)
			reviewURL := configuredCoveragePath + "?" + url.Values{"review": {"1"}, "as_of": {nativeFindingTime(at)}}.Encode()
			review := nativeConsoleRequest(t, srv, http.MethodGet, reviewURL, http.StatusOK)
			row := func(body, repo string) string {
				t.Helper()
				_, tail, found := strings.Cut(body, "<h3>fixture/"+repo+"</h3>")
				if !found {
					return ""
				}
				part, _, closed := strings.Cut(tail, "</li>")
				if !closed {
					t.Fatal("incomplete coverage row")
				}
				return part
			}
			for _, repo := range []string{"boundary", "older"} {
				r := row(all, repo)
				if !strings.Contains(r, "全範囲の成功記録") || !strings.Contains(r, "試行と最後の成功") {
					t.Errorf("%s historical success or evidence link lost", repo)
				}
				if strings.Contains(r, "収集間隔が未設定のため、鮮度を判定できません") != tc.unknown {
					t.Errorf("%s freshness assessment unavailable reason not distinguished", repo)
				}
				if strings.Contains(r, "古い記録") != (!tc.unknown && repo == "older") {
					t.Errorf("%s old-record status changed or inferred without interval", repo)
				}
				if got := row(review, repo) != ""; got != (tc.unknown || repo == "older") {
					t.Errorf("%s review membership = %t, unknown interval = %t", repo, got, tc.unknown)
				}
			}
			wantCount := "要確認 3 件"
			if tc.unknown {
				wantCount = "要確認 4 件"
			}
			if !strings.Contains(all, wantCount) || !strings.Contains(review, wantCount) {
				t.Errorf("review count does not include all evidence requiring review: want %q", wantCount)
			}
			for repo, label := range map[string]string{"failed": "取得失敗", "missing": "記録なし"} {
				if !strings.Contains(row(review, repo), label) {
					t.Errorf("%s absent from review or changed status", repo)
				}
			}
			nativeConsoleRequest(t, srv, http.MethodHead, reviewURL, http.StatusOK)
			if got := nativeSnapshot(t, db); got != before || srv.cfg.PollInterval != tc.interval || srv.cfg.ConfigRevision != 17 {
				t.Fatal("coverage read changed source records or configuration")
			}
		})
	}
}

func TestConfiguredCoverageUnknownIntervalKeepsExistingProtectedAccess(t *testing.T) {
	srv, db := newFindingsAPITestServer(t)
	before := nativeSnapshot(t, db)
	const review = configuredCoveragePath + "?review=1"
	viewer := newAccessFixture(t, "console", webauth.Viewer)
	h := srv.protectedHandler(srv.routes(), viewer.gate)
	serveAccess(t, h, viewer.request(http.MethodGet, review, nil), http.StatusForbidden)
	serveAccess(t, h, viewer.request(http.MethodHead, review, nil), http.StatusForbidden)
	admin := newAccessFixture(t, "console", webauth.Admin)
	h = srv.protectedHandler(srv.routes(), admin.gate)
	serveAccess(t, h, admin.request(http.MethodGet, review, nil), http.StatusOK)
	serveAccess(t, h, admin.request(http.MethodHead, review, nil), http.StatusOK)
	if before != nativeSnapshot(t, db) {
		t.Fatal("protected coverage read changed retained records")
	}
}
