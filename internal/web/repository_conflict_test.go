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
			r := httptest.NewRequest(http.MethodPost, base+tc.action, strings.NewReader(form+"0&csrf_token=fixture"))
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			r.Header.Set("Accept", "text/html")
			r.AddCookie(&http.Cookie{Name: "csrf_token", Value: "fixture"})
			w := httptest.NewRecorder()
			s.Handler().ServeHTTP(w, r)
			if w.Code != http.StatusConflict || !bytes.Equal(saved, read()) {
				t.Fatalf("stale submission status=%d or changed saved file", w.Code)
			}
			for _, want := range []string{`role="alert"`, tc.owner + "/shared", "保存されませんでした", "必要な場合だけ", `href="/settings#observed-repos"`} {
				if !strings.Contains(w.Body.String(), want) {
					t.Errorf("missing conflict guidance %q", want)
				}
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
