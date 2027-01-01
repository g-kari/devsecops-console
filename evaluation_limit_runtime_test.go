package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/config"
	"github.com/g-kari/dependabot-alert-notice/internal/model"
	"github.com/g-kari/dependabot-alert-notice/internal/queue"
	"github.com/g-kari/dependabot-alert-notice/internal/store"
	"github.com/g-kari/dependabot-alert-notice/internal/web"
)

// Uses the normal settings route and the existing fetch handler with a
// synthetic client and an unstarted queue. No evaluator or network is run.
func TestSavedWebEvaluationLimitAppliesToNextTargetFetch(t *testing.T) {
	for _, tc := range []struct {
		value int
		want  int
	}{
		{2, 2},
		{0, 10},
	} {
		t.Run(strconv.Itoa(tc.value), func(t *testing.T) {
			db := store.New()
			defer func() { _ = db.Close() }()
			target := config.Target{Owner: "org", Repo: "api"}
			cfg := config.Defaults()
			cfg.Targets = []config.Target{target}
			cfg.Evaluator.AutoEval = true
			cfg.Evaluator.MaxEvalPerPoll = 8
			path := filepath.Join(t.TempDir(), "config.yaml")
			if err := config.Save(path, cfg); err != nil {
				t.Fatal(err)
			}
			srv := web.New(cfg, path, db, nil)
			w := httptest.NewRecorder()
			srv.Handler().ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/settings", nil))
			if w.Code != http.StatusOK {
				t.Fatalf("settings GET = %d", w.Code)
			}
			var cookie *http.Cookie
			for _, c := range w.Result().Cookies() {
				if c.Name == "csrf_token" {
					cookie = c
					break
				}
			}
			if cookie == nil {
				t.Fatal("missing csrf cookie")
			}
			form := url.Values{"csrf_token": {cookie.Value}, "revision": {"0"}, "eval_max_per_poll": {strconv.Itoa(tc.value)}}
			r := httptest.NewRequest(http.MethodPost, "/settings", strings.NewReader(form.Encode()))
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			r.AddCookie(cookie)
			w = httptest.NewRecorder()
			srv.Handler().ServeHTTP(w, r)
			if w.Code != http.StatusSeeOther {
				t.Fatalf("settings POST = %d", w.Code)
			}
			for n := 1; n <= 12; n++ {
				db.SaveObserved(&model.AlertRecord{
					Alert:      model.Alert{Owner: target.Owner, Repo: target.Repo, Number: n, Severity: model.SeverityCritical},
					EvalStatus: model.EvalStatusPending,
					NotifiedAt: time.Now(),
				})
			}
			q := queue.New(20, 1)
			defer q.Stop()
			if err := makeFetchHandler(cfg, &policyFetchClient{}, db, q, nil, nil)(context.Background(), queue.Job{Payload: target}); err != nil {
				t.Fatal(err)
			}
			if got := q.Len(); got != tc.want {
				t.Errorf("next target fetch queued %d, want %d", got, tc.want)
			}
		})
	}
}
