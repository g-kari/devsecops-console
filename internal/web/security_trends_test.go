package web

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/model"
	"github.com/g-kari/dependabot-alert-notice/internal/store"
	"github.com/g-kari/dependabot-alert-notice/internal/webauth"
)

func TestTrendPageSeparatesUnknownAndInternalRecords(t *testing.T) {
	srv, _ := newFindingsAPITestServer(t)
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/security/trends", nil)
	d := store.SecurityTrendDay{Date: "2026-12-01", InternalReceipts: 3, UnknownReceipts: 2, MissingReferences: 1}
	d.Unclassified = 1
	srv.renderNativeFindings(w, r, 200, "security_trends.html", securityTrendsPage{Source: "dependabot", Category: "vulnerability", Days: []store.SecurityTrendDay{d}})
	for _, want := range []string{"参照先欠落 1 件", "内部記録", "由来不明", "収集・取込の記録なし・不明", "<td>3</td><td>2</td>"} {
		if !strings.Contains(w.Body.String(), want) {
			t.Errorf("trend page missing %q", want)
		}
	}
}

func TestTrendPageShowsOnlyFirstClosureAcrossReopen(t *testing.T) {
	srv, db := newFindingsAPITestServer(t)
	ctx := t.Context()
	start := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	srv.consoleNow = func() time.Time { return start.Add(72 * time.Hour) }
	observe := func(state string, at time.Time) {
		t.Helper()
		run, err := db.StartIngestRun(ctx, "dependabot", "example/service", at)
		if err != nil {
			t.Fatal(err)
		}
		alert := model.Alert{Owner: "example", Repo: "service", Number: 1, State: state, CVEID: "CVE-2099-0001"}
		if err := db.ObserveDependabot(ctx, alert, run.ID, at); err != nil {
			t.Fatal(err)
		}
	}
	observe("fixed", start)
	findings, err := db.QueryFindings(ctx)
	if err != nil || len(findings) != 1 {
		t.Fatalf("findings=%v err=%v", findings, err)
	}
	id := findings[0].ID
	c, err := db.RecordInvestigation(ctx, store.InvestigationChange{
		Action: "create", Actor: "analyst", Reason: "review", Findings: []string{id},
		Name: "case", Owner: "team", Due: start.Add(12 * time.Hour),
	}, start)
	if err != nil {
		t.Fatal(err)
	}
	closeCase := func(revision int, at time.Time) {
		t.Helper()
		if _, err := db.RecordInvestigation(ctx, store.InvestigationChange{
			Action: "update", ID: c.ID, Revision: revision, Actor: "analyst", Reason: "done", Status: "closed",
		}, at); err != nil {
			t.Fatal(err)
		}
	}
	closeCase(1, start.Add(2*time.Hour))
	reopenedAt := start.Add(24 * time.Hour)
	observe("open", reopenedAt)
	observations, err := db.QueryObservations(ctx, id)
	if err != nil || len(observations) != 2 {
		t.Fatalf("observations=%v err=%v", observations, err)
	}
	if _, err := db.WriteAuditedInvestigation(ctx, store.InvestigationChange{
		Action: "reopen", ID: c.ID, Revision: 2, Target: id, Evidence: observations[1].ID, Reason: "confirmed",
	}, store.InvestigationAccess{
		Anchor: id, DecisionID: webDigest("reopen"), ActorDigest: webDigest("analyst"),
		Recheck: func([]store.InvestigationMember) (time.Time, error) { return reopenedAt, nil },
	}); err != nil {
		t.Fatal(err)
	}
	closeCase(3, start.Add(48*time.Hour))

	body := nativeConsoleRequest(t, srv, http.MethodGet, "/security/trends?start=2026-12-01&end=2026-12-04", 200)
	_, section, ok := strings.Cut(body, `<h2 id="trend-cases">`)
	if !ok || !strings.Contains(section, "期限前 / 当日の初回終了") || !strings.Contains(section, "初回終了までの平均時間") {
		t.Error("case headings must identify the first closure")
	}
	for _, tc := range []struct{ date, counts, closure string }{
		{"2026-12-01", "<td>0</td><td>0</td>", "<td>1 / 1</td><td>2.0 時間</td>"},
		{"2026-12-02", "<td>1</td><td>1</td>", "初回終了なし"},
		{"2026-12-03", "<td>0</td><td>0</td>", "初回終了なし"},
	} {
		_, tail, found := strings.Cut(section, `<th scope="row">`+tc.date+"</th>")
		row, _, _ := strings.Cut(tail, "</tr>")
		if !found || !strings.Contains(row, tc.counts) || !strings.Contains(row, tc.closure) || strings.Contains(row, "終了記録なし") {
			t.Errorf("%s: expected %q and %q, got %q", tc.date, tc.counts, tc.closure, row)
		}
	}
}

func TestTrendPageReadOnlyScopedAndUnknown(t *testing.T) {
	srv, db := newFindingsAPITestServer(t)
	srv.consoleNow = func() time.Time { return time.Date(2026, 11, 7, 11, 0, 0, 0, time.UTC) }
	at := time.Date(2026, 11, 5, 0, 0, 0, 0, time.UTC)
	run, err := db.StartIngestRun(t.Context(), "dependabot", "example", at)
	if err != nil {
		t.Fatal(err)
	}
	for _, repo := range []string{"service", "hidden"} {
		alert := model.Alert{Owner: "example", Repo: repo, Number: 1, State: "open", CVEID: "CVE-2099-0001", Summary: "Synthetic advisory"}
		if err := db.ObserveDependabot(t.Context(), alert, run.ID, at); err != nil {
			t.Fatal(err)
		}
	}
	srv.cfg.Targets[0].Excludes = []string{"hidden"}
	before := nativeSnapshot(t, db)
	if !strings.Contains(nativeConsoleRequest(t, srv, http.MethodGet, "/security", 200), `href="/security/trends"`) {
		t.Fatal("overview missing trends link")
	}
	body := nativeConsoleRequest(t, srv, http.MethodGet, "/security/trends", 200)
	for _, want := range []string{"2026-10-31", "2026-11-07", "UTC", "新規", "解消", "再発", "滞留", "SLA", "収集範囲", "不明", "監視対象外", "ローカル", "<th scope=\"row\">2026-11-05</th><td>1</td><td>1</td>"} {
		if !strings.Contains(body, want) {
			t.Errorf("missing %q", want)
		}
	}
	if strings.Contains(body, "Synthetic advisory") || strings.Contains(body, "example/hidden") {
		t.Error("private details in aggregate")
	}
	nativeConsoleRequest(t, srv, http.MethodHead, "/security/trends", 200)
	nativeConsoleRequest(t, srv, http.MethodGet, "/security/trends?source=trivy&start=2026-11-01&end=2026-11-03", 200)
	for _, source := range []string{"epss_feed", "epss_offline", "kev_feed", "kev_offline"} {
		feed := nativeConsoleRequest(t, srv, http.MethodGet, "/security/trends?source="+source, 200)
		if strings.Contains(feed, "検出元の変化と滞留") || !strings.Contains(feed, "収集範囲と実行記録") {
			t.Errorf("feed %s should show receipt history without a finding lifecycle", source)
		}
	}
	for _, bad := range []string{"start=bad", "source=other", "start=2026-09-01&end=2026-11-03", "end=2026-11-08", "source=trivy&source=dependabot", "asset_id=bad", "extra=1"} {
		nativeConsoleRequest(t, srv, http.MethodGet, "/security/trends?"+bad, 400)
	}
	if after := nativeSnapshot(t, db); after != before {
		t.Error("trend read changed history")
	}
}

func TestTrendPageRequiresConsoleScopeAndReportsTiming(t *testing.T) {
	srv, db := newFindingsAPITestServer(t)
	id := seedConsoleDependabot(t, db, "sample", 1, "CVE-2099-0001")
	detail, err := db.GetFindingDetail(t.Context(), id)
	if err != nil {
		t.Fatal(err)
	}
	f := newAccessFixture(t, "asset:"+detail.Asset.ID, webauth.Viewer)
	h := srv.protectedHandler(srv.routes(), f.gate)
	path := "/security/trends?asset_id=" + detail.Asset.ID
	serveAccess(t, h, f.request("GET", path, nil), 403)
	f.grant(t, "console", webauth.Viewer)
	w := serveAccess(t, h, f.request("GET", path, nil), 200)
	if !strings.Contains(w.Header().Get("Server-Timing"), "trends;dur=") || !strings.Contains(w.Body.String(), "案件の記録なし") {
		t.Fatal("missing timing or missing-case evidence")
	}
}
