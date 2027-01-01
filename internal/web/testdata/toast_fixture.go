package web

import (
	"encoding/json"
	"flag"
	"fmt"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/model"
	"github.com/g-kari/dependabot-alert-notice/internal/queue"
)

var toastOutput = flag.String("toast-output", "", "synthetic dashboard output")

func TestToastFixture(t *testing.T) {
	srv, db, _ := newTestServer(t)
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Fatal(err)
		}
	})
	srv.jobQueue = queue.New(50, 1)
	pages := make(map[string]string)
	render := func(path string) {
		t.Helper()
		w := httptest.NewRecorder()
		srv.handleDashboard(w, httptest.NewRequest("GET", path, nil))
		if w.Code != 200 {
			t.Fatalf("GET %s: %d", path, w.Code)
		}
		pages[path] = w.Body.String()
	}
	render("/?view=repo&q=")
	render("/?view=cve&q=")
	for i := 1; i <= 18; i++ {
		alert := model.Alert{
			Number: i, Owner: "testorg", Repo: fmt.Sprintf("sample-%02d", i),
			PackageName: "demo", Severity: model.SeverityHigh, CreatedAt: time.Now(),
		}
		if !db.Save(&model.AlertRecord{Alert: alert, State: model.AlertStatePending}) {
			t.Fatalf("save row %d", i)
		}
	}
	render("/?view=repo")
	render("/?view=cve")
	for _, view := range []string{"cve", "repo"} {
		render("/?view=" + view + "&q=sample-01")
	}
	for i := 1; i <= dashboardPageSize+1; i++ {
		alert := model.Alert{
			Number: i, Owner: "testorg", Repo: fmt.Sprintf("paged-%02d", i),
			PackageName: "paged", Severity: model.SeverityHigh, CreatedAt: time.Now(),
			CVSSScore: 10 - float64(i)/10, CVSSKnown: true,
		}
		if !db.Save(&model.AlertRecord{Alert: alert, State: model.AlertStatePending}) {
			t.Fatalf("save paged row %d", i)
		}
		if i == dashboardPageSize {
			render("/?view=cve&q=paged")
		}
	}
	render("/?view=cve&q=paged-01")
	for _, view := range []string{"cve", "repo"} {
		render("/?view=" + view + "&q=absent")
		render("/?q=absent&view=" + view)
		render("/?q=paged-&view=" + view)
		// Keep the 26-row switch results separate from the 25-row CVE snapshot above.
		render("/?view=" + view + "&q=paged-")
		for page := 1; page <= 2; page++ {
			render(fmt.Sprintf("/?view=%s&page=%d&q=paged", view, page))
			render(fmt.Sprintf("/?view=%s&page=%d&q=paged-", view, page))
		}
	}
	alert := model.Alert{
		Number: 42, Owner: "testorg", Repo: "mobile-dashboard", PackageName: "demo",
		CVEID: "CVE-2026-12345", Severity: model.SeverityHigh, CreatedAt: time.Now(),
		DefaultBranch: "release/stable-2026", Contributors: []string{"dashboard-maintainer"},
	}
	if !db.Save(&model.AlertRecord{Alert: alert, State: model.AlertStatePending}) {
		t.Fatal("save mobile dashboard row")
	}
	render("/?view=cve&q=mobile-dashboard")
	data, err := json.Marshal(pages)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(*toastOutput, data, 0600); err != nil {
		t.Fatal(err)
	}
}
