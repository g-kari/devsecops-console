package web

import (
	"bytes"
	"context"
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
	"github.com/g-kari/dependabot-alert-notice/internal/feed"
)

func rssTimeoutFixture(t *testing.T) (*Server, http.Handler, *http.Cookie) {
	t.Helper()
	srv, db, _ := newTestServer(t)
	t.Cleanup(func() { _ = db.Close() })
	srv.cfg.RSS = config.RSSConfig{
		Enabled: true, RefreshInterval: time.Hour, RequestTimeout: 10 * time.Second,
		MaxItemsPerFeed: 100, RetentionDays: 90,
		Feeds: []config.RSSFeed{{Name: "Fixture", URL: "https://example.com/fixture.xml", Enabled: true}},
	}
	srv.cfgPath = filepath.Join(t.TempDir(), "config.yaml")
	if err := config.Save(srv.cfgPath, srv.cfg); err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()
	page := httptest.NewRecorder()
	h.ServeHTTP(page, httptest.NewRequest(http.MethodGet, "/settings", nil))
	if page.Code != http.StatusOK {
		t.Fatalf("settings GET status=%d", page.Code)
	}
	for _, cookie := range page.Result().Cookies() {
		if cookie.Name == "csrf_token" {
			return srv, h, cookie
		}
	}
	t.Fatal("settings GET did not issue CSRF cookie")
	return nil, nil, nil
}

func postRSSTimeout(h http.Handler, cookie *http.Cookie, revision string, values []string, suffix string) *httptest.ResponseRecorder {
	form := url.Values{
		"revision": {revision}, "enabled": {"true"}, "refresh_interval": {"30m"},
		"max_items_per_feed": {"50"}, "retention_days": {"60"},
	}
	if values != nil {
		form["request_timeout"] = values
	}
	if cookie != nil {
		form.Set("csrf_token", cookie.Value)
	}
	req := httptest.NewRequest(http.MethodPost, "/settings/rss/config"+suffix, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if cookie != nil {
		req.AddCookie(cookie)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	return w
}

func TestRSSSettingsRequestTimeoutPOST(t *testing.T) {
	for _, tc := range []struct {
		name     string
		values   []string
		revision string
		noCSRF   bool
		suffix   string
		status   int
		want     time.Duration
	}{
		{name: "explicit timeout", values: []string{"45s"}, revision: "0", status: 303, want: 45 * time.Second},
		{name: "compound timeout", values: []string{"1m30s"}, revision: "0", status: 303, want: 90 * time.Second},
		{name: "legacy form preserves timeout", revision: "0", status: 303, want: 10 * time.Second},
		{name: "query alone does not edit timeout", revision: "0", suffix: "?request_timeout=45s", status: 303, want: 10 * time.Second},
		{name: "blank rejected", values: []string{""}, revision: "0", status: 400, want: 10 * time.Second},
		{name: "malformed rejected", values: []string{"soon"}, revision: "0", status: 400, want: 10 * time.Second},
		{name: "zero rejected", values: []string{"0s"}, revision: "0", status: 400, want: 10 * time.Second},
		{name: "negative rejected", values: []string{"-1s"}, revision: "0", status: 400, want: 10 * time.Second},
		{name: "overflow rejected", values: []string{"999999999999999999999h"}, revision: "0", status: 400, want: 10 * time.Second},
		{name: "duplicate fields rejected", values: []string{"30s", "45s"}, revision: "0", status: 400, want: 10 * time.Second},
		{name: "stale revision rejected", values: []string{"45s"}, revision: "1", status: 409, want: 10 * time.Second},
		{name: "missing CSRF rejected", values: []string{"45s"}, revision: "0", noCSRF: true, status: 403, want: 10 * time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, h, cookie := rssTimeoutFixture(t)
			beforeRSS := srv.cfg.RSS
			before, err := os.ReadFile(srv.cfgPath)
			if err != nil {
				t.Fatal(err)
			}
			if tc.noCSRF {
				cookie = nil
			}
			w := postRSSTimeout(h, cookie, tc.revision, tc.values, tc.suffix)
			if w.Code != tc.status {
				t.Errorf("status=%d, want %d, body=%s", w.Code, tc.status, w.Body.String())
			}
			wantRSS := beforeRSS
			wantRevision := uint64(0)
			if tc.status == http.StatusSeeOther {
				wantRSS.RefreshInterval = 30 * time.Minute
				wantRSS.MaxItemsPerFeed = 50
				wantRSS.RetentionDays = 60
				wantRSS.RequestTimeout = tc.want
				wantRevision = 1
				if w.Header().Get("Location") != "/settings#rss-feeds" {
					t.Errorf("redirect=%q, want settings RSS section", w.Header().Get("Location"))
				}
			} else {
				after, err := os.ReadFile(srv.cfgPath)
				if err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(before, after) {
					t.Error("rejected request changed config file")
				}
			}
			if !reflect.DeepEqual(srv.cfg.RSS, wantRSS) || srv.cfg.ConfigRevision != wantRevision {
				t.Errorf("live RSS=%+v revision=%d, want %+v revision=%d", srv.cfg.RSS, srv.cfg.ConfigRevision, wantRSS, wantRevision)
			}
			loaded, err := config.Load(srv.cfgPath)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(loaded.RSS, wantRSS) || loaded.ConfigRevision != wantRevision {
				t.Errorf("saved RSS=%+v revision=%d, want %+v revision=%d", loaded.RSS, loaded.ConfigRevision, wantRSS, wantRevision)
			}
		})
	}
}

func TestRSSSettingsRequestTimeoutRender(t *testing.T) {
	_, h, cookie := rssTimeoutFixture(t)
	for _, want := range []string{"10s", "45s"} {
		if want == "45s" {
			w := postRSSTimeout(h, cookie, "0", []string{want}, "")
			if w.Code != http.StatusSeeOther {
				t.Fatalf("save status=%d, want 303", w.Code)
			}
		}
		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/settings", nil)
		req.AddCookie(cookie)
		h.ServeHTTP(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("settings GET status=%d", w.Code)
		}
		body := w.Body.String()
		formStart := strings.Index(body, `action="/settings/rss/config"`)
		if formStart < 0 {
			t.Fatal("RSS settings form missing")
		}
		form := body[formStart:]
		formEnd := strings.Index(form, "</form>")
		if formEnd < 0 {
			t.Fatal("RSS settings form not closed")
		}
		form = form[:formEnd]
		for _, fragment := range []string{`<label for="rss-timeout">取得タイムアウト</label>`, `id="rss-timeout"`, `name="request_timeout" value="` + want + `"`} {
			if !strings.Contains(form, fragment) {
				t.Errorf("RSS config form missing %s", fragment)
			}
		}
	}
}

func TestRSSSettingsRequestTimeoutEffectiveOnNextRefresh(t *testing.T) {
	srv, h, cookie := rssTimeoutFixture(t)
	var timeout time.Duration
	calls := 0
	srv.fetchFeed = func(_ context.Context, _ string, options feed.FetchOptions) (feed.FetchResult, error) {
		calls++
		timeout = options.Timeout
		return feed.FetchResult{Items: []feed.Item{{ExternalID: "fixture", Title: "fixture"}}}, nil
	}
	w := postRSSTimeout(h, cookie, "0", []string{"45s"}, "")
	if w.Code != http.StatusSeeOther {
		t.Fatalf("save status=%d, want 303", w.Code)
	}
	if err := srv.RefreshFeeds(context.Background()); err != nil {
		t.Fatal(err)
	}
	if calls != 1 || timeout != 45*time.Second {
		t.Fatalf("saved timeout not used by next refresh: calls=%d timeout=%s", calls, timeout)
	}
}
