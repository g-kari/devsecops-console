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
