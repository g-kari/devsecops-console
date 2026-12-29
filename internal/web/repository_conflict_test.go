package web

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/g-kari/dependabot-alert-notice/internal/config"
	"github.com/g-kari/dependabot-alert-notice/internal/policy"
)

func TestRepositoryConflictRequiresExplicitRetry(t *testing.T) {
	for _, tc := range []struct{ owner, action string }{
		{"bravo", "exclude"}, {"bravo", "include"}, {"alpha", "exclude"}, {"alpha", "include"},
	} {
		t.Run(tc.owner+"/"+tc.action, func(t *testing.T) {
			s, _ := newFindingsAPITestServer(t)
			s.cfgPath = filepath.Join(t.TempDir(), "config.yaml")
			s.cfg.Targets = []config.Target{{Owner: "alpha"}, {Owner: "bravo"}}
			first := "exclude"
			if tc.action == "include" {
				s.cfg.Targets[1].Excludes = []string{"shared"}
				if tc.owner == "alpha" {
					first = "include"
					s.cfg.Targets[0].Excludes = []string{"shared"}
				}
			}
			const base = "/settings/repositories/"
			postInventoryForm(t, s, base+first, "owner=alpha&repo=shared&revision=0", http.StatusSeeOther)
			read := func() []byte {
				t.Helper()
				data, err := os.ReadFile(s.cfgPath)
				if err != nil {
					t.Fatal(err)
				}
				return data
			}
			saved := read()
			form := "owner=" + tc.owner + "&repo=shared&revision="
			handler := s.Handler()
			for _, accept := range []struct {
				name   string
				values []string
				html   bool
			}{
				{"html", []string{"text/html"}, true},
				{"absent", nil, false},
				{"wildcard", []string{"*/*"}, false},
				{"json", []string{"application/json"}, false},
				{"zero", []string{"text/html;q=0, application/json"}, false},
				{"zero with wildcard", []string{"text/html;Q=0.000, */*"}, false},
				{"suffix", []string{"text/htmlx"}, false},
				{"parameter", []string{`application/json;note="a,text/html,b"`}, false},
				{"uppercase", []string{"TEXT/HTML"}, true},
				{"browser", []string{"text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"}, true},
				{"multiple lines", []string{"application/json", `text/html;profile="a,b";q=0.8`}, true},
			} {
				t.Run(accept.name, func(t *testing.T) {
					r := httptest.NewRequest(http.MethodPost, base+tc.action, strings.NewReader(form+"0&csrf_token=fixture"))
					r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
					for _, value := range accept.values {
						r.Header.Add("Accept", value)
					}
					r.AddCookie(&http.Cookie{Name: "csrf_token", Value: "fixture"})
					w := httptest.NewRecorder()
					handler.ServeHTTP(w, r)
					if w.Code != http.StatusConflict || !bytes.Equal(saved, read()) {
						t.Fatalf("stale submission status=%d or changed saved file", w.Code)
					}
					if !accept.html {
						if got := w.Header().Get("Content-Type"); got != "text/plain; charset=utf-8" || w.Body.String() != "設定が更新されています\n" {
							t.Errorf("Accept %q: want unchanged plain conflict, got %q", accept.values, got)
						}
						return
					}
					if got := w.Header().Get("Content-Type"); got != "text/html; charset=utf-8" {
						t.Errorf("Accept %q: want HTML conflict, got %q", accept.values, got)
					}
					for _, want := range []string{`role="alert"`, tc.owner + "/shared", "保存されませんでした", "必要な場合だけ", `href="/settings#observed-repos"`} {
						if !strings.Contains(w.Body.String(), want) {
							t.Errorf("missing conflict guidance %q", want)
						}
					}
				})
			}
			check := func(revision uint64, bravo bool) {
				t.Helper()
				if s.cfg.ConfigRevision != revision || policy.IsMonitored(s.cfg.Targets, "alpha", "shared") != (first == "include") ||
					policy.IsMonitored(s.cfg.Targets, "bravo", "shared") != bravo {
					t.Fatalf("unexpected revision %d or targets %+v", s.cfg.ConfigRevision, s.cfg.Targets)
				}
			}
			check(1, tc.action == "exclude")
			if tc.owner == "bravo" {
				postInventoryForm(t, s, base+tc.action, form+"1", http.StatusSeeOther)
				check(2, tc.action == "include")
			}
		})
	}
}
