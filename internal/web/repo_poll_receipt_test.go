package web

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/g-kari/dependabot-alert-notice/internal/model"
)

func TestRepoPollReceiptUsesDisplayedRepository(t *testing.T) {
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
	body := w.Body.String()
	if w.Code != http.StatusOK || strings.Count(body, `id="repo-poll-status" role="status" aria-atomic="true"></div>`) != 1 ||
		strings.Count(body, `<script id="repo-poll-script">`) != 1 {
		t.Fatalf("status %d: expected one empty receipt region and one receipt script", w.Code)
	}
	for _, owner := range owners {
		target := owner + "/shared"
		_, rest, found := strings.Cut(body, `data-key="repo:`+target+`"`)
		summary, _, closed := strings.Cut(rest, "</summary>")
		if !found || !closed || !strings.Contains(summary, `class="cve-pkg">`+target+`</span>`) {
			t.Fatalf("missing displayed repository %s", target)
		}
		_, fields, found := strings.Cut(summary, `<form method="POST" action="/api/poll/repo"`)
		form, _, closed := strings.Cut(fields, "</form>")
		if !found || !closed || !strings.Contains(form, `name="owner" value="`+owner+`"`) ||
			!strings.Contains(form, `name="repo" value="shared"`) {
			t.Errorf("%s: poll form does not identify the displayed receipt target", target)
		}
	}
}
