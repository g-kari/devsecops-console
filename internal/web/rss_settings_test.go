package web

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/config"
)

func TestRSSSettings_EditSaveIdentifiesSameNameFeeds(t *testing.T) {
	srv, db, _ := newTestServer(t)
	t.Cleanup(func() { _ = db.Close() })
	srv.cfg.RSS.Feeds = []config.RSSFeed{
		{Name: "A & B", URL: "https://example.org/private/one"},
		{Name: "Other", URL: "https://example.org/other"},
		{Name: "A & B", URL: "https://example.org/private/two"},
	}
	page := httptest.NewRecorder()
	srv.Handler().ServeHTTP(page, httptest.NewRequest(http.MethodGet, "/settings", nil))
	if page.Code != http.StatusOK {
		t.Fatalf("settings status = %d", page.Code)
	}
	for index, target := range map[string]string{
		"0": "（配信元1「A &amp; B」）",
		"2": "（配信元3「A &amp; B」）",
	} {
		action := "/settings/rss/" + index + "/edit"
		before, rest, found := strings.Cut(page.Body.String(), `action="`+action+`"`)
		form, _, closed := strings.Cut(rest, "</form>")
		if !found || !closed {
			t.Fatalf("missing edit form for %s", action)
		}
		start := strings.LastIndex(before, "<details")
		if start < 0 || !strings.Contains(before[start:], `<summary aria-label="名前・URLを編集`+target+`">名前・URLを編集</summary>`) {
			t.Errorf("%s: want disclosure identifying %q", action, target)
		}
		for _, want := range []string{
			`id="feed-name-` + index + `" aria-label="フィード名` + target + `"`,
			`id="feed-url-` + index + `" aria-label="RSS / Atom URL` + target + `"`,
			`aria-label="編集を保存` + target + `">編集を保存</button>`,
		} {
			if !strings.Contains(form, want) {
				t.Errorf("%s: want %q", action, want)
			}
		}
	}
}

func TestRSSSettings_ToggleAndDeleteIdentifySameNameFeeds(t *testing.T) {
	srv, db, _ := newTestServer(t)
	t.Cleanup(func() { _ = db.Close() })
	for enabled, toggle := range map[bool]string{true: "停止", false: "再開"} {
		srv.cfg.RSS.Feeds = []config.RSSFeed{
			{Name: "A & B", URL: "https://example.org/one", Enabled: enabled},
			{Name: "Other", URL: "https://example.org/other"},
			{Name: "A & B", URL: "https://example.org/two", Enabled: enabled},
		}
		page := httptest.NewRecorder()
		srv.Handler().ServeHTTP(page, httptest.NewRequest(http.MethodGet, "/settings", nil))
		for index, target := range map[string]string{
			"0": "（配信元1「A &amp; B」）",
			"2": "（配信元3「A &amp; B」）",
		} {
			for op, label := range map[string]string{"toggle": toggle, "delete": "登録解除"} {
				action := "/settings/rss/" + index + "/" + op
				_, rest, found := strings.Cut(page.Body.String(), `action="`+action+`"`)
				form, _, closed := strings.Cut(rest, "</form>")
				want := `aria-label="` + label + target + `">` + label + `</button>`
				if !found || !closed || !strings.Contains(form, want) {
					t.Errorf("%s: want %q", action, want)
				}
			}
		}
	}
}

func TestRSSSettings_AddToggleDeletePersists(t *testing.T) {
	srv, _, _ := newTestServer(t)
	srv.cfg.RSS = config.RSSConfig{RefreshInterval: time.Hour, RequestTimeout: 10 * time.Second, MaxItemsPerFeed: 100, RetentionDays: 90}
	srv.cfgPath = filepath.Join(t.TempDir(), "config.yaml")
	if err := config.Save(srv.cfgPath, srv.cfg); err != nil {
		t.Fatal(err)
	}

	page := httptest.NewRecorder()
	srv.Handler().ServeHTTP(page, httptest.NewRequest(http.MethodGet, "/settings", nil))
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), "RSSフィードを追加") {
		t.Fatalf("settings page status=%d, RSS form missing=%v", page.Code, !strings.Contains(page.Body.String(), "RSSフィードを追加"))
	}
	cookie := page.Result().Cookies()[0]
	post := func(path string, values url.Values) *httptest.ResponseRecorder {
		t.Helper()
		values.Set("csrf_token", cookie.Value)
		values.Set("revision", ""+strings.TrimSpace(values.Get("revision")))
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(values.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.AddCookie(cookie)
		w := httptest.NewRecorder()
		srv.Handler().ServeHTTP(w, req)
		return w
	}

	add := url.Values{"name": {"Security Feed"}, "url": {"https://example.com/security.xml"}, "revision": {"0"}}
	if w := post("/settings/rss/add", add); w.Code != http.StatusSeeOther {
		t.Fatalf("add status=%d body=%s", w.Code, w.Body.String())
	}
	loaded, err := config.Load(srv.cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if !loaded.RSS.Enabled || len(loaded.RSS.Feeds) != 1 || !loaded.RSS.Feeds[0].Enabled {
		t.Fatalf("added feed not active in saved config: %+v", loaded.RSS)
	}
	if w := post("/settings/rss/add", url.Values{"name": {"Duplicate"}, "url": {"https://example.com/security.xml"}, "revision": {"1"}}); w.Code != http.StatusConflict {
		t.Fatalf("duplicate status=%d, want 409", w.Code)
	}
	if w := post("/settings/rss/0/toggle", url.Values{"revision": {"1"}}); w.Code != http.StatusSeeOther {
		t.Fatalf("toggle status=%d body=%s", w.Code, w.Body.String())
	}
	if srv.cfg.RSS.Feeds[0].Enabled {
		t.Fatal("feed should be disabled")
	}
	if w := post("/settings/rss/0/delete", url.Values{"revision": {"2"}}); w.Code != http.StatusSeeOther {
		t.Fatalf("delete status=%d body=%s", w.Code, w.Body.String())
	}
	loaded, err = config.Load(srv.cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if len(loaded.RSS.Feeds) != 0 || loaded.RSS.Enabled {
		t.Fatalf("feed should be removed and RSS disabled: %+v", loaded.RSS)
	}
}

func TestRSSSettings_RejectsInvalidURLAndMissingCSRF(t *testing.T) {
	srv, _, _ := newTestServer(t)
	srv.cfg.RSS = config.RSSConfig{RefreshInterval: time.Hour, RequestTimeout: 10 * time.Second, MaxItemsPerFeed: 100, RetentionDays: 90}
	values := url.Values{"name": {"bad"}, "url": {"http://127.0.0.1/feed"}, "revision": {"0"}}
	req := httptest.NewRequest(http.MethodPost, "/settings/rss/add", strings.NewReader(values.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)
	if w.Code != http.StatusForbidden {
		t.Fatalf("missing CSRF status=%d, want 403", w.Code)
	}
	cookieW := httptest.NewRecorder()
	srv.Handler().ServeHTTP(cookieW, httptest.NewRequest(http.MethodGet, "/settings", nil))
	cookie := cookieW.Result().Cookies()[0]
	values.Set("csrf_token", cookie.Value)
	req = httptest.NewRequest(http.MethodPost, "/settings/rss/add", strings.NewReader(values.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(cookie)
	w = httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)
	if w.Code != http.StatusBadRequest || len(srv.cfg.RSS.Feeds) != 0 {
		t.Fatalf("invalid URL status=%d, feeds=%d", w.Code, len(srv.cfg.RSS.Feeds))
	}
}
