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
