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
	defer db.Close()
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
		summary, _, _ := strings.Cut(rest, "</summary>")
		if !found {
			t.Fatalf("missing group %s", name)
		}
		for _, want := range []string{
			`action="/api/poll/repo"`,
			`name="owner" value="` + owner + `"`,
			`name="repo" value="shared"`,
			`aria-label="` + name + ` を今すぐ取得">今すぐ取得</button>`,
		} {
			if !strings.Contains(summary, want) {
				t.Errorf("%s: missing %q", name, want)
			}
		}
	}
}
