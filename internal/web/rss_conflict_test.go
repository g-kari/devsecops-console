package web

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/config"
)

func TestRSSConflictAccept(t *testing.T) {
	s, db, _ := newTestServer(t)
	t.Cleanup(func() { _ = db.Close() })
	s.cfgPath = filepath.Join(t.TempDir(), "config.yaml")
	s.cfg.ConfigRevision = 1
	s.cfg.RSS.Feeds = []config.RSSFeed{{Name: "same", URL: "https://example.org/b", Enabled: true}}
	if err := config.Save(s.cfgPath, s.cfg); err != nil {
		t.Fatal(err)
	}
	saved, err := os.ReadFile(s.cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		accept []string
		html   bool
	}{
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
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodPost, "/settings/rss/0/delete", strings.NewReader("revision=0&csrf_token=fixture"))
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			for _, value := range tc.accept {
				r.Header.Add("Accept", value)
			}
			r.AddCookie(&http.Cookie{Name: "csrf_token", Value: "fixture"})
			w := httptest.NewRecorder()
			s.Handler().ServeHTTP(w, r)
			after, err := os.ReadFile(s.cfgPath)
			if err != nil {
				t.Fatal(err)
			}
			if w.Code != http.StatusConflict || !bytes.Equal(saved, after) || s.cfg.ConfigRevision != 1 || len(s.cfg.RSS.Feeds) != 1 {
				t.Fatalf("Accept %q: want 409 and unchanged config, got %d revision %d feeds %+v", tc.accept, w.Code, s.cfg.ConfigRevision, s.cfg.RSS.Feeds)
			}
			wantType, wantBody := "text/plain; charset=utf-8", "RSS設定が更新されています\n"
			if tc.html {
				wantType, wantBody = "text/html; charset=utf-8", `href="/settings#rss-feeds"`
			}
			if got := w.Header().Get("Content-Type"); got != wantType || !strings.Contains(w.Body.String(), wantBody) {
				t.Errorf("Accept %q: got %q, want %q with %q", tc.accept, got, wantType, wantBody)
			}
		})
	}
}

func TestRSSConflictAfterFeedRemoval(t *testing.T) {
	for _, index := range []string{"1", "2"} {
		for _, action := range []string{"edit", "toggle", "delete"} {
			t.Run(index+"/"+action, func(t *testing.T) {
				s, db, _ := newTestServer(t)
				t.Cleanup(func() { _ = db.Close() })
				s.cfgPath = filepath.Join(t.TempDir(), "config.yaml")
				s.cfg.RSS = config.RSSConfig{
					Enabled: true, RefreshInterval: time.Hour, RequestTimeout: 10 * time.Second,
					MaxItemsPerFeed: 100, RetentionDays: 90,
					Feeds: []config.RSSFeed{
						{Name: "same", URL: "https://example.org/a", Enabled: true},
						{Name: "same", URL: "https://example.org/b", Enabled: true},
						{Name: "same", URL: "https://example.org/c", Enabled: false},
					},
				}
				want := slices.Clone(s.cfg.RSS.Feeds[1:])
				postInventoryForm(t, s, "/settings/rss/0/delete", "revision=0", http.StatusSeeOther)
				saved, err := os.ReadFile(s.cfgPath)
				if err != nil {
					t.Fatal(err)
				}
				form := "revision=0&csrf_token=fixture&name=edited&url=https://example.org/new"
				r := httptest.NewRequest(http.MethodPost, "/settings/rss/"+index+"/"+action, strings.NewReader(form))
				r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				r.Header.Set("Accept", "text/html")
				r.AddCookie(&http.Cookie{Name: "csrf_token", Value: "fixture"})
				w := httptest.NewRecorder()
				s.Handler().ServeHTTP(w, r)
				after, err := os.ReadFile(s.cfgPath)
				if err != nil {
					t.Fatal(err)
				}
				if w.Code != http.StatusConflict || !bytes.Equal(saved, after) || s.cfg.ConfigRevision != 1 || !slices.Equal(s.cfg.RSS.Feeds, want) {
					t.Fatalf("want unchanged feeds and 409, got %d revision %d feeds %+v", w.Code, s.cfg.ConfigRevision, s.cfg.RSS.Feeds)
				}
				for _, text := range []string{`role="alert"`, "保存されませんでした", "名前とURL", `href="/settings#rss-feeds"`} {
					if !strings.Contains(w.Body.String(), text) {
						t.Errorf("missing conflict guidance %q", text)
					}
				}
			})
		}
	}
}
