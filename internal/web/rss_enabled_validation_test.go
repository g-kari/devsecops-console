package web

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/config"
	"github.com/g-kari/dependabot-alert-notice/internal/webauth"
	"gopkg.in/yaml.v3"
)

func TestRSSSettingsEnabledRequiresExplicitBodyChoice(t *testing.T) {
	for _, tc := range []struct {
		name     string
		initial  bool
		enabled  []string
		query    string
		revision string
		wantCode int
		want     bool
	}{
		{"on_to_off", true, []string{"false"}, "", "7", 303, false},
		{"off_to_on", false, []string{"true"}, "", "7", 303, true},
		{"missing", true, nil, "", "7", 400, true},
		{"blank", true, []string{""}, "", "7", 400, true},
		{"malformed", true, []string{"yes"}, "", "7", 400, true},
		{"uppercase", true, []string{"TRUE"}, "", "7", 400, true},
		{"whitespace", true, []string{" false "}, "", "7", 400, true},
		{"duplicate", true, []string{"false", "true"}, "", "7", 400, true},
		{"duplicate_same", true, []string{"false", "false"}, "", "7", 400, true},
		{"query_only", true, nil, "?enabled=false", "7", 400, true},
		{"body_and_query", true, []string{"false"}, "?enabled=true", "7", 400, true},
		{"stale", true, []string{"false"}, "", "6", 409, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, db, _ := newTestServer(t)
			t.Cleanup(func() { _ = db.Close() })
			srv.cfg.ConfigRevision = 7
			srv.cfg.RSS = config.RSSConfig{
				Enabled:         tc.initial,
				RefreshInterval: time.Hour,
				RequestTimeout:  9 * time.Second,
				MaxItemsPerFeed:  100,
				RetentionDays:   90,
				Feeds:           []config.RSSFeed{{Name: "Synthetic", URL: "https://fixture.invalid/feed.xml", Enabled: false}},
			}
			srv.cfgPath = filepath.Join(t.TempDir(), "config.yaml")
			if err := config.Save(srv.cfgPath, srv.cfg); err != nil {
				t.Fatal(err)
			}
			oldRSS := srv.cfg.RSS
			before, err := os.ReadFile(srv.cfgPath)
			if err != nil {
				t.Fatal(err)
			}
			beforeCfg, err := yaml.Marshal(srv.cfg)
			if err != nil {
				t.Fatal(err)
			}
			select {
			case <-srv.feedConfigChanged:
				t.Fatal("fixture already signaled feed schedule")
			default:
			}
			h := srv.Handler()
			page := httptest.NewRecorder()
			h.ServeHTTP(page, httptest.NewRequest(http.MethodGet, "/settings", nil))
			if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), `name="enabled"`) {
				t.Fatal("existing settings form missing")
			}
			var cookie *http.Cookie
			for _, c := range page.Result().Cookies() {
				if c.Name == "csrf_token" {
					cookie = c
				}
			}
			if cookie == nil {
				t.Fatal("missing existing CSRF cookie")
			}
			form := url.Values{
				"revision": {tc.revision}, "csrf_token": {cookie.Value},
				"refresh_interval": {"30m"}, "max_items_per_feed": {"75"}, "retention_days": {"60"},
			}
			if tc.enabled != nil {
				form["enabled"] = tc.enabled
			}
			req := httptest.NewRequest(http.MethodPost, "/settings/rss/config"+tc.query, strings.NewReader(form.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.AddCookie(cookie)
			w := httptest.NewRecorder()
			h.ServeHTTP(w, req)
			if w.Code != tc.wantCode || srv.cfg.RSS.Enabled != tc.want {
				t.Errorf("status=%d enabled=%t; want %d %t", w.Code, srv.cfg.RSS.Enabled, tc.wantCode, tc.want)
			}
			after, err := os.ReadFile(srv.cfgPath)
			if err != nil {
				t.Fatal(err)
			}
			if tc.wantCode != http.StatusSeeOther {
				current, err := yaml.Marshal(srv.cfg)
				if err != nil || !bytes.Equal(beforeCfg, current) || !bytes.Equal(before, after) || srv.cfg.ConfigRevision != 7 {
					t.Error("rejected setting changed persisted or live configuration")
				}
				select {
				case <-srv.feedConfigChanged:
					t.Error("rejected setting signaled feed schedule")
				default:
				}
				return
			}
			if w.Header().Get("Location") != "/settings#rss-feeds" {
				t.Error("existing successful return changed")
			}
			wantRSS := oldRSS
			wantRSS.Enabled, wantRSS.RefreshInterval, wantRSS.MaxItemsPerFeed, wantRSS.RetentionDays = tc.want, 30*time.Minute, 75, 60
			current, err := srv.ConfigurationSnapshot()
			var persisted config.Config
			persistErr := yaml.Unmarshal(after, &persisted)
			if err != nil || persistErr != nil || current.Revision != 8 || persisted.ConfigRevision != 8 ||
				!reflect.DeepEqual(current.Config.RSS, wantRSS) || !reflect.DeepEqual(persisted.RSS, wantRSS) {
				t.Error("valid existing fields, feed pause state or saved timeout changed unexpectedly")
			}
			select {
			case <-srv.feedConfigChanged:
			default:
				t.Error("successful existing setting did not signal feed schedule")
			}
			reopen := httptest.NewRecorder()
			h.ServeHTTP(reopen, httptest.NewRequest(http.MethodGet, "/settings", nil))
			chosen := `value="false" selected`
			if tc.want {
				chosen = `value="true" selected`
			}
			_, tail, found := strings.Cut(reopen.Body.String(), `id="rss-enabled"`)
			field, _, closed := strings.Cut(tail, "</select>")
			if reopen.Code != http.StatusOK || !found || !closed || !strings.Contains(field, chosen) {
				t.Error("reopened existing form did not reflect saved setting")
			}
		})
	}
}

func TestRSSSettingsEnabledPreservesExistingProtectedDenial(t *testing.T) {
	srv, db, _ := newTestServer(t)
	t.Cleanup(func() { _ = db.Close() })
	before := srv.cfg.RSS.Enabled
	f := newAccessFixture(t, "console", webauth.Admin)
	h := srv.protectedHandler(srv.routes(), f.gate)
	serveAccess(t, h, f.request(http.MethodPost, "/settings/rss/config", url.Values{"enabled": {"false"}}), http.StatusForbidden)
	if srv.cfg.RSS.Enabled != before {
		t.Fatal("denied protected operation changed configuration")
	}
}
