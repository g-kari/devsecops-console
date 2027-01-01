package web

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/g-kari/dependabot-alert-notice/internal/model"
)

func TestDashboardRepoPollIdentifiesOwnerAndRepository(t *testing.T) {
	srv, db, _ := newTestServer(t)
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Errorf("close dashboard store: %v", err)
		}
	})
	owners := []string{"org", "testorg"}
	for _, owner := range owners {
		if !db.Save(&model.AlertRecord{
			Alert: model.Alert{Owner: owner, Repo: "shared", Number: 1, Severity: model.SeverityHigh},
			State: model.AlertStatePending,
		}) {
			t.Fatalf("save %s/shared", owner)
		}
	}
	w := httptest.NewRecorder()
	srv.handleDashboard(w, httptest.NewRequest(http.MethodGet, "/?view=repo", nil))
	for _, owner := range owners {
		name := owner + "/shared"
		_, rest, found := strings.Cut(w.Body.String(), `data-key="repo:`+name+`"`)
		if !found {
			t.Fatalf("missing group %s", name)
		}
		summary, _, _ := strings.Cut(rest, "</summary>")
		_, fields, found := strings.Cut(summary, `<form method="POST" action="/api/poll/repo"`)
		form, _, closed := strings.Cut(fields, "</form>")
		if !found || !closed {
			t.Fatalf("%s: missing POST form for /api/poll/repo", name)
		}
		for _, want := range []string{
			`name="owner" value="` + owner + `"`,
			`name="repo" value="shared"`,
			`aria-label="` + name + ` を今すぐ取得">今すぐ取得</button>`,
		} {
			if !strings.Contains(form, want) {
				t.Errorf("%s: missing %q", name, want)
			}
		}
	}
}
