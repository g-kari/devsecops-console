package web

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/config"
)

func TestRSSSettings_ToggleReturnsOnlyToSavedFeed(t *testing.T) {
	s, db, _ := newTestServer(t)
	t.Cleanup(func() { _ = db.Close() })
	s.cfgPath = filepath.Join(t.TempDir(), "config.yaml")
	s.cfg.RSS = config.RSSConfig{
		RefreshInterval: time.Hour, RequestTimeout: 10 * time.Second, MaxItemsPerFeed: 100, RetentionDays: 90,
		Feeds: []config.RSSFeed{
			{Name: "Shared", URL: "https://example.org/one"},
			{Name: "Shared", URL: "https://example.org/two", Enabled: true},
		},
	}
	handler := s.Handler()
	page := func() string {
		t.Helper()
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/settings", nil))
		if w.Code != http.StatusOK {
			t.Fatalf("settings status = %d", w.Code)
		}
		return w.Body.String()
	}
	resultLocation := regexp.MustCompile(`^/settings#rss-feeds-[0-9a-f]+$`)
	var previous string
	for _, tc := range []struct{ revision, state string }{{"0", "停止"}, {"1", "再開"}} {
		req := httptest.NewRequest(http.MethodPost, "/settings/rss/1/toggle", strings.NewReader("revision="+tc.revision+"&csrf_token=fixture"))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.AddCookie(&http.Cookie{Name: "csrf_token", Value: "fixture"})
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		location := w.Header().Get("Location")
		if w.Code != http.StatusSeeOther || !resultLocation.MatchString(location) {
			t.Fatalf("%s: want opaque result fragment, got %d %q", tc.state, w.Code, location)
		}
		id := `id="` + strings.TrimPrefix(location, "/settings#") + `"`
		html := page()
		want := id + ` role="status" tabindex="-1" hidden>配信元2「Shared」を` + tc.state + `しました</span>`
		if strings.Count(html, want) != 1 || (previous != "" && strings.Contains(html, previous)) {
			t.Fatalf("%s: missing unique result or stale revision", tc.state)
		}
		previous = id
		saved, err := config.Load(s.cfgPath)
		if err != nil {
			t.Fatal(err)
		}
		if saved.ConfigRevision != s.cfg.ConfigRevision || saved.RSS.Feeds[0].Enabled || saved.RSS.Feeds[1].Enabled != (tc.state == "再開") {
			t.Fatalf("%s: unexpected saved revision or feed state", tc.state)
		}
		s.cfg.ConfigRevision++
		if strings.Contains(page(), id) {
			t.Fatal("unchanged feeds matched the previous revision")
		}
		s.cfg.ConfigRevision--
		feeds := s.cfg.RSS.Feeds
		feeds[0], feeds[1] = feeds[1], feeds[0]
		if strings.Contains(page(), id) {
			t.Fatal("reordered feeds matched the previous result")
		}
		s.cfg.RSS.Feeds = feeds[1:]
		if strings.Contains(page(), id) {
			t.Fatal("removed feed matched the previous result")
		}
		feeds[0], feeds[1] = feeds[1], feeds[0]
		s.cfg.RSS.Feeds = feeds
	}
}

func TestRSSSettings_EditReturnsOnlyToSavedFeed(t *testing.T) {
	s, db, _ := newTestServer(t)
	t.Cleanup(func() { _ = db.Close() })
	s.cfgPath = filepath.Join(t.TempDir(), "config.yaml")
	first := config.RSSFeed{Name: "Shared", URL: "https://example.org/one", Enabled: true}
	s.cfg.RSS = config.RSSConfig{
		RefreshInterval: time.Hour, RequestTimeout: 10 * time.Second, MaxItemsPerFeed: 100, RetentionDays: 90,
		Feeds: []config.RSSFeed{first, {Name: "Before", URL: "https://example.org/two"}},
	}
	handler := s.Handler()
	edited := config.RSSFeed{Name: "Shared", URL: "https://example.org/private/new"}
	values := url.Values{"name": {edited.Name}, "url": {edited.URL}, "revision": {"0"}, "csrf_token": {"fixture"}}
	req := httptest.NewRequest(http.MethodPost, "/settings/rss/1/edit", strings.NewReader(values.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(&http.Cookie{Name: "csrf_token", Value: "fixture"})
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	location := w.Header().Get("Location")
	if w.Code != http.StatusSeeOther || !regexp.MustCompile(`^/settings#rss-feeds-[0-9a-f]+$`).MatchString(location) {
		t.Fatalf("want opaque edit result, got %d %q", w.Code, location)
	}
	saved, err := config.Load(s.cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if saved.ConfigRevision != 1 || len(saved.RSS.Feeds) != 2 || saved.RSS.Feeds[0] != first || saved.RSS.Feeds[1] != edited {
		t.Fatal("unexpected saved revision, target or paused state")
	}
	page := func() string {
		t.Helper()
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/settings", nil))
		if w.Code != http.StatusOK {
			t.Fatalf("settings status = %d", w.Code)
		}
		return w.Body.String()
	}
	id := `id="` + strings.TrimPrefix(location, "/settings#") + `"`
	want := id + ` role="status" tabindex="-1" hidden>配信元2「Shared」の編集を保存しました</span>`
	if html := page(); strings.Count(html, id) != 1 || !strings.Contains(html, want) {
		t.Fatal("missing unique edit result for the saved row")
	}
	s.cfg.ConfigRevision++
	if strings.Contains(page(), id) {
		t.Fatal("stale result after revision change")
	}
	s.cfg.ConfigRevision--
	s.cfg.RSS.Feeds = []config.RSSFeed{edited, first}
	if strings.Contains(page(), id) {
		t.Fatal("stale result after reordering same-name feeds")
	}
	s.cfg.RSS.Feeds = []config.RSSFeed{first}
	if strings.Contains(page(), id) {
		t.Fatal("stale result after removal")
	}
}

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
	for index, source := range map[string]string{"0": "配信元1", "2": "配信元3"} {
		target := "（" + source + "「A &amp; B」）"
		action := "/settings/rss/" + index + "/edit"
		before, rest, found := strings.Cut(page.Body.String(), `action="`+action+`"`)
		form, _, closed := strings.Cut(rest, "</form>")
		if !found || !closed {
			t.Fatalf("missing edit form for %s", action)
		}
		row := strings.LastIndex(before, `<li class="settings-entry">`)
		if row < 0 || !strings.Contains(before[row:], source+` <strong>A &amp; B</strong>`) {
			t.Errorf("%s: missing visible %s beside registered name", action, source)
		}
		start := strings.LastIndex(before, "<details")
		if start < 0 || !strings.Contains(before[start:], `<summary aria-label="名前・URLを編集`+target+`">名前・URLを編集</summary>`) {
			t.Errorf("%s: want disclosure identifying %q", action, target)
		}
		for _, want := range []string{
			`id="feed-name-` + index + `" aria-label="フィード名` + target + `"`,
			`id="feed-url-` + index + `" aria-label="RSS / Atom URL` + target + `"`,
			`aria-label="編集を保存` + target + `">編集を保存（` + source + `）</button>`,
			`type="reset" class="btn btn-ghost" aria-label="取り消す` + target + `">取り消す</button>`,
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
	if w := post("/settings/rss/0/delete", url.Values{"revision": {"2"}}); w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/settings#"+rssDeleteIDs(3, nil)[0] {
		t.Fatalf("delete status=%d location=%q body=%s", w.Code, w.Header().Get("Location"), w.Body.String())
	}
	loaded, err = config.Load(srv.cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if len(loaded.RSS.Feeds) != 0 || loaded.RSS.Enabled {
		t.Fatalf("feed should be removed and RSS disabled: %+v", loaded.RSS)
	}
	empty := httptest.NewRecorder()
	srv.Handler().ServeHTTP(empty, httptest.NewRequest(http.MethodGet, "/settings", nil))
	if !strings.Contains(empty.Body.String(), `id="`+rssDeleteIDs(3, nil)[0]+`" role="status" tabindex="-1" hidden>最後の配信元の登録を解除しました。定期取得は停止しました。</span>`) {
		t.Fatal("missing result for last removal")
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
func TestRSSSettings_AddReturnsOnlyToNewFeed(t *testing.T) {
	s, db, _ := newTestServer(t)
	t.Cleanup(func() { _ = db.Close() })
	s.cfgPath = filepath.Join(t.TempDir(), "config.yaml")
	first := config.RSSFeed{Name: "Shared", URL: "https://example.org/one", Enabled: true}
	added := config.RSSFeed{Name: "Shared", URL: "https://example.org/private/two", Enabled: true}
	s.cfg.RSS = config.RSSConfig{RefreshInterval: time.Hour, RequestTimeout: 10 * time.Second, MaxItemsPerFeed: 100, RetentionDays: 90, Feeds: []config.RSSFeed{first}}
	handler := s.Handler()
	values := url.Values{"name": {added.Name}, "url": {added.URL}, "revision": {"0"}, "csrf_token": {"fixture"}}
	req := httptest.NewRequest(http.MethodPost, "/settings/rss/add", strings.NewReader(values.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(&http.Cookie{Name: "csrf_token", Value: "fixture"})
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	location := w.Header().Get("Location")
	if w.Code != http.StatusSeeOther || !regexp.MustCompile(`^/settings#rss-feeds-[0-9a-f]+$`).MatchString(location) {
		t.Fatalf("want opaque add result, got %d %q", w.Code, location)
	}
	saved, err := config.Load(s.cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if saved.ConfigRevision != 1 || !saved.RSS.Enabled || len(saved.RSS.Feeds) != 2 || saved.RSS.Feeds[0] != first || saved.RSS.Feeds[1] != added {
		t.Fatal("unexpected saved revision or feeds")
	}
	page := func() string {
		t.Helper()
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/settings", nil))
		if w.Code != http.StatusOK {
			t.Fatalf("settings status = %d", w.Code)
		}
		return w.Body.String()
	}
	id := `id="` + strings.TrimPrefix(location, "/settings#") + `"`
	want := id + ` role="status" tabindex="-1" hidden>配信元2「Shared」を追加しました</span>`
	html := page()
	if strings.Count(html, id) != 1 || !strings.Contains(html, want) {
		t.Fatal("missing unique add result")
	}
	_, after, _ := strings.Cut(html, want)
	row, _, _ := strings.Cut(after, "</li>")
	if !strings.Contains(row, "続けて追加") || !strings.Contains(row, `href="`+added.URL+`"`) {
		t.Fatal("missing next action or incorrect result row")
	}
	s.cfg.ConfigRevision++
	if strings.Contains(page(), id) {
		t.Fatal("stale revision matched")
	}
	s.cfg.ConfigRevision--
	s.cfg.RSS.Feeds = []config.RSSFeed{added, first}
	if strings.Contains(page(), id) {
		t.Fatal("reordered same-name feeds matched")
	}
	s.cfg.RSS.Feeds = []config.RSSFeed{first}
	if strings.Contains(page(), id) {
		t.Fatal("removed feed matched")
	}
}

func TestRSSSettings_DeleteReturnsToGap(t *testing.T) {
	for _, tc := range []struct{ index, next, message string }{
		{"1", "three", "解除前の配信元2の登録を解除しました。次の配信元は現在の2番目です。"},
		{"3", "three", "解除前の配信元4の登録を解除しました。現在の末尾は3番目です。"},
	} {
		t.Run(tc.index, func(t *testing.T) {
			s, db, _ := newTestServer(t)
			t.Cleanup(func() { _ = db.Close() })
			s.cfgPath = filepath.Join(t.TempDir(), "config.yaml")
			s.cfg.RSS = config.RSSConfig{RefreshInterval: time.Hour, RequestTimeout: 10 * time.Second, MaxItemsPerFeed: 100, RetentionDays: 90}
			for _, path := range []string{"one", "two", "three", "four"} {
				s.cfg.RSS.Feeds = append(s.cfg.RSS.Feeds, config.RSSFeed{Name: "Shared", URL: "https://example.org/" + path, Enabled: true})
			}
			handler := s.Handler()
			req := httptest.NewRequest(http.MethodPost, "/settings/rss/"+tc.index+"/delete", strings.NewReader("revision=0&csrf_token=fixture"))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.AddCookie(&http.Cookie{Name: "csrf_token", Value: "fixture"})
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, req)
			loc := w.Header().Get("Location")
			if w.Code != http.StatusSeeOther || !regexp.MustCompile(`^/settings#rss-feeds-[0-9a-f]+$`).MatchString(loc) {
				t.Fatalf("delete returned %d %q", w.Code, loc)
			}
			id := `id="` + strings.TrimPrefix(loc, "/settings#") + `"`
			page := func() string {
				out := httptest.NewRecorder()
				handler.ServeHTTP(out, httptest.NewRequest(http.MethodGet, "/settings", nil))
				if out.Code != http.StatusOK {
					t.Fatalf("settings status %d", out.Code)
				}
				return out.Body.String()
			}
			html := page()
			_, after, ok := strings.Cut(html, id+` role="status" tabindex="-1" hidden>`+tc.message+`</li>`)
			if !ok || strings.Count(html, id) != 1 || !regexp.MustCompile(`^\s*(<li [^>]* hidden>[^<]*</li>\s*)?<li class="settings-entry">`).MatchString(after) {
				t.Fatal("missing distinct status before remaining row")
			}
			if link := regexp.MustCompile(`<a href="([^"]+)"`).FindStringSubmatch(after); len(link) != 2 || link[1] != "https://example.org/"+tc.next {
				t.Fatal("wrong next link")
			}
			s.cfg.ConfigRevision++
			if strings.Contains(page(), id) {
				t.Fatal("stale revision")
			}
			s.cfg.ConfigRevision--
			feeds := s.cfg.RSS.Feeds
			feeds[0], feeds[1] = feeds[1], feeds[0]
			if strings.Contains(page(), id) {
				t.Fatal("stale order")
			}
			feeds[0], feeds[1] = feeds[1], feeds[0]
			s.cfg.RSS.Feeds = feeds[:len(feeds)-1]
			if strings.Contains(page(), id) {
				t.Fatal("stale result after a feed disappeared")
			}
		})
	}
}
