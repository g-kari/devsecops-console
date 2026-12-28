package web

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/g-kari/dependabot-alert-notice/internal/config"
	"github.com/g-kari/dependabot-alert-notice/internal/model"
)

func TestRepositorySuccessReturnsToSavedOwnerAndRevision(t *testing.T) {
	s, db := newFindingsAPITestServer(t)
	s.cfgPath = filepath.Join(t.TempDir(), "config.yaml")
	s.cfg.Targets = []config.Target{{Owner: "alpha"}, {Owner: "bravo"}}
	for _, owner := range []string{"alpha", "bravo"} {
		if _, err := db.SaveObservedWithError(t.Context(), &model.AlertRecord{Alert: model.Alert{Owner: owner, Repo: "shared", Number: 1, State: "open"}}); err != nil {
			t.Fatal(err)
		}
	}
	handler := s.Handler()
	for _, tc := range []struct{ action, revision, fragment, state string }{
		{"exclude", "0", "observed-repos-1-bravo/shared", "対象外"},
		{"include", "1", "observed-repos-2-bravo/shared", "監視中"},
	} {
		req := httptest.NewRequest(http.MethodPost, "/settings/repositories/"+tc.action, strings.NewReader("owner=bravo&repo=shared&revision="+tc.revision+"&csrf_token=fixture"))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Accept", "text/html")
		req.AddCookie(&http.Cookie{Name: "csrf_token", Value: "fixture"})
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		if w.Code != 303 || w.Header().Get("Location") != "/settings#"+tc.fragment {
			t.Errorf("%s: got %d %q, want 303 to %s", tc.action, w.Code, w.Header().Get("Location"), tc.fragment)
		}
		page := httptest.NewRecorder()
		handler.ServeHTTP(page, httptest.NewRequest(http.MethodGet, "/settings", nil))
		want := `id="` + tc.fragment + `" role="status" tabindex="-1" hidden>bravo/shared の設定は保存済みです（` + tc.state + `）</span>`
		if strings.Count(page.Body.String(), want) != 1 {
			t.Errorf("%s: missing unique non-button result %q", tc.action, want)
		}
	}
}
