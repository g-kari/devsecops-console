package web

import (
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
	for i := 1; i <= 18; i++ {
		alert := model.Alert{
			Number: i, Owner: "testorg", Repo: fmt.Sprintf("sample-%02d", i),
			PackageName: "demo", Severity: model.SeverityHigh, CreatedAt: time.Now(),
		}
		if !db.Save(&model.AlertRecord{Alert: alert, State: model.AlertStatePending}) {
			t.Fatalf("save row %d", i)
		}
	}
	w := httptest.NewRecorder()
	srv.handleDashboard(w, httptest.NewRequest("GET", "/?view=repo", nil))
	if err := os.WriteFile(*toastOutput, w.Body.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
}
