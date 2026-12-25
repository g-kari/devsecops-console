package web

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/config"
)

func TestSettingsSaveReturnsToSection(t *testing.T) {
	for _, section := range []string{"poll-settings", "notification-settings", "slack-settings", "discord-settings", "cli-paths", "ai-evaluation", "sandbox-settings", "settings-all", "settings-save", "", "//example.org"} {
		srv, _, _ := newTestServer(t)
		req := httptest.NewRequest(http.MethodPost, "/settings", strings.NewReader(url.Values{"settings_section": {section}}.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		srv.Handler().ServeHTTP(w, req)
		want := "/settings?saved=1"
		if section != "" && section != "//example.org" {
			want += "#" + section
		}
		if w.Code != 303 || w.Header().Get("Location") != want {
			t.Errorf("section %s: %d %s", section, w.Code, w.Header().Get("Location"))
		}
	}
}

func TestSettingsSlackApproverRows(t *testing.T) {
	for _, tc := range []struct {
		name string
		form url.Values
		code int
		want []string
	}{
		{"multiple rows and legacy commas", url.Values{"slack_allowed_user_ids": {" U111 ", "U222,U333", "U222", ""}}, 303, []string{"U111", "U222", "U333"}},
		{"remove one", url.Values{"slack_allowed_user_ids": {"", "U222"}}, 303, []string{"U222"}},
		{"missing keeps list", url.Values{}, 303, []string{"U111", "U222"}},
		{"empty needs confirmation", url.Values{"slack_allowed_user_ids": {"", " , "}}, 400, []string{"U111", "U222"}},
		{"confirm unrestricted", url.Values{"slack_allowed_user_ids": {""}, "slack_allow_all": {"true"}}, 303, nil},
		{"conflicting scope", url.Values{"slack_allowed_user_ids": {"U111"}, "slack_allow_all": {"true"}}, 400, []string{"U111", "U222"}},
		{"stale submission", url.Values{"slack_allowed_user_ids": {"U333"}, "revision": {"1"}}, 409, []string{"U111", "U222"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, _, _ := newTestServer(t)
			srv.cfg.Slack.AllowedUserIDs = []string{"U111", "U222"}
			srv.cfg.DisableApproval = true
			srv.cfg.Slack.ChannelID = "C123"
			srv.cfgPath = filepath.Join(t.TempDir(), "config.yaml")
			tc.form.Set("notification_interval", "30m")
			req := httptest.NewRequest(http.MethodPost, "/settings", strings.NewReader(tc.form.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			w := httptest.NewRecorder()
			srv.Handler().ServeHTTP(w, req)
			if w.Code != tc.code || !slices.Equal(srv.cfg.Slack.AllowedUserIDs, tc.want) {
				t.Fatalf("status=%d, ids=%v, want %d, %v", w.Code, srv.cfg.Slack.AllowedUserIDs, tc.code, tc.want)
			}
			if !srv.cfg.DisableApproval || srv.cfg.Slack.ChannelID != "C123" {
				t.Fatal("editing approvers changed unsubmitted approval or notification settings")
			}
			if tc.code != http.StatusSeeOther {
				if srv.cfg.ConfigRevision != 0 || srv.cfg.NotificationInterval != 0 {
					t.Fatal("rejected submission changed other settings")
				}
				return
			}
			saved, err := config.Load(srv.cfgPath)
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(saved.Slack.AllowedUserIDs, tc.want) {
				t.Fatalf("saved IDs = %v, want %v", saved.Slack.AllowedUserIDs, tc.want)
			}
		})
	}
}

func TestSettingsMultiValueControlsAndFeedEdit(t *testing.T) {
	srv, _, _ := newTestServer(t)
	srv.cfg.Targets[0].Excludes = []string{"archive", "demo"}
	srv.cfg.Slack.AllowedUserIDs = []string{"U111", "U222"}
	srv.cfg.RSS = config.RSSConfig{RefreshInterval: time.Hour, RequestTimeout: 10 * time.Second, MaxItemsPerFeed: 100, RetentionDays: 90, Feeds: []config.RSSFeed{
		{Name: "First", URL: "https://example.org/one", Enabled: true},
		{Name: "Second", URL: "https://example.org/two"},
	}}
	srv.cfgPath = filepath.Join(t.TempDir(), "config.yaml")
	handler := srv.Handler()
	page := httptest.NewRecorder()
	handler.ServeHTTP(page, httptest.NewRequest(http.MethodGet, "/settings", nil))
	body := page.Body.String()
	for _, fragment := range []string{
		`href="#monitor-targets"`, `href="#rss-feeds"`, `href="#slack-settings"`,
		`action="/settings/targets/0/excludes/0/delete"`, `action="/settings/targets/0/excludes/1/delete"`,
		`action="/settings/rss/0/edit"`, `action="/settings/rss/1/edit"`,
		`name="slack_allowed_user_ids" value="U111"`, `name="slack_allowed_user_ids" value="U222"`,
		`name="slack_command_user_ids"`, `https://api.slack.com/apps?new_app=1&amp;manifest_yaml=display_information`, `name="slack_allow_all"`, `data-add-member`,
	} {
		if !strings.Contains(body, fragment) {
			t.Errorf("missing control %s", fragment)
		}
	}
	cookie := page.Result().Cookies()[0]
	for _, tc := range []struct {
		feedURL string
		code    int
	}{
		{"https://example.org/one", 409},
		{"https://example.org/new", 303},
		{"https://example.org/other", 409},
	} {
		form := url.Values{"name": {"New"}, "url": {tc.feedURL}, "csrf_token": {cookie.Value}, "revision": {"0"}}
		req := httptest.NewRequest(http.MethodPost, "/settings/rss/1/edit", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.AddCookie(cookie)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		if w.Code != tc.code {
			t.Fatalf("edit %s: status=%d want %d", tc.feedURL, w.Code, tc.code)
		}
	}
	saved, err := config.Load(srv.cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if saved.RSS.Enabled || len(saved.RSS.Feeds) != 2 || saved.RSS.Feeds[0].Name != "First" || !saved.RSS.Feeds[0].Enabled || saved.RSS.Feeds[1].URL != "https://example.org/new" || saved.RSS.Feeds[1].Enabled {
		t.Errorf("unexpected RSS settings after editing: %+v", saved.RSS)
	}
}

func TestSettingsTargetAndExclusionListsPersist(t *testing.T) {
	srv, _, _ := newTestServer(t)
	srv.cfgPath = filepath.Join(t.TempDir(), "config.yaml")
	handler := srv.Handler()
	for _, tc := range []struct{ path, form string }{
		{"/settings/targets/add", "owner=team&repo=api"},
		{"/settings/targets/add", "owner=team&repo=worker"},
		{"/settings/targets/0/excludes/add", "repo=archive"},
		{"/settings/targets/0/excludes/add", "repo=demo"},
		{"/settings/targets/0/excludes/add", "repo=DEMO"},
		{"/settings/targets/1/excludes/add", "repo=other"},
		{"/settings/targets/0/excludes/0/delete", ""},
	} {
		req := httptest.NewRequest(http.MethodPost, tc.path, strings.NewReader(tc.form))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		if w.Code != http.StatusSeeOther {
			t.Fatalf("POST %s (%s): status=%d", tc.path, tc.form, w.Code)
		}
	}
	saved, err := config.Load(srv.cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	targets := saved.Targets
	if len(targets) != 4 || targets[2].Repo != "api" || targets[3].Repo != "worker" ||
		!slices.Equal(targets[0].Excludes, []string{"demo"}) || !slices.Equal(targets[1].Excludes, []string{"other"}) {
		t.Fatalf("unexpected targets after adding and removing individual entries: %+v", targets)
	}
}

func TestSlackCommandUsersIndependentOfApproval(t *testing.T) {
	srv, _, _ := newTestServer(t)
	srv.cfgPath = filepath.Join(t.TempDir(), "config.yaml")
	srv.cfg.Slack.AllowedUserIDs = []string{"U111"}
	for _, value := range []string{" U222, U222, U333 ", ""} {
		form := url.Values{"slack_channel_id": {""}, "slack_command_user_ids": {value}}
		req := httptest.NewRequest(http.MethodPost, "/settings", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		srv.Handler().ServeHTTP(w, req)
		if w.Code != 303 {
			t.Fatal(w.Code)
		}
		saved, err := config.Load(srv.cfgPath)
		if err != nil {
			t.Fatal(err)
		}
		var want []string
		if value != "" {
			want = []string{"U222", "U333"}
		}
		if saved.Slack.ChannelID != "" || !slices.Equal(saved.Slack.CommandUserIDs, want) || !slices.Equal(saved.Slack.AllowedUserIDs, []string{"U111"}) {
			t.Fatal("unexpected Slack settings")
		}
	}
}
