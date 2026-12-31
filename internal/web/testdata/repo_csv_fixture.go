package web

import (
	"flag"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/g-kari/dependabot-alert-notice/internal/config"
)

var repoCSVOutput = flag.String("repo-csv-output", "", "synthetic repository dashboard")

func TestRepoCSVFixture(t *testing.T) {
	srv, db, _ := newTestServer(t)
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Error(err)
		}
	})
	srv.cfg.Targets = nil
	for _, suffix := range []string{"a", "b"} {
		owner := strings.Repeat("W", 38) + suffix
		srv.cfg.Targets = append(srv.cfg.Targets, config.Target{Owner: owner})
		record := makeSearchRecord(owner, "shared", "demo", "CVE-2026-1234", "", "")
		record.Alert.Number = 7
		record.Alert.DefaultBranch = "main"
		record.Alert.HTMLURL = "https://github.com/" + owner + "/shared/security/dependabot/7"
		if !db.Save(record) {
			t.Fatalf("save %s", owner)
		}
	}
	w := httptest.NewRecorder()
	srv.handleDashboard(w, httptest.NewRequest("GET", "/?view=repo", nil))
	if w.Code != 200 {
		t.Fatalf("dashboard returned %d", w.Code)
	}
	if err := os.WriteFile(*repoCSVOutput, w.Body.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
}
