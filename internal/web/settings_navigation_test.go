package web

import (
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
)

func TestSettingsDirectoryLinksReachRenderedGroups(t *testing.T) {
	srv, _, _ := newTestServer(t)
	links := regexp.MustCompile(`href="#([a-z-]+)"`)
	for _, provider := range []string{"claude", "codex", "hermes"} {
		t.Run(provider, func(t *testing.T) {
			srv.cfg.Evaluator.Provider = provider
			res := httptest.NewRecorder()
			srv.handleSettings(res, httptest.NewRequest(http.MethodGet, "/settings", nil))
			body := res.Body.String()
			_, nav, ok := strings.Cut(body, `<nav class="settings-directory"`)
			directory, _, end := strings.Cut(nav, `</nav>`)
			if res.Code != http.StatusOK || !ok || !end {
				t.Fatalf("missing settings directory, status=%d", res.Code)
			}
			// Keep standard fragment links usable without scripts. The filter is not part of any saved form.
			if !strings.Contains(directory, `for="settings-search"`) || strings.Contains(directory, "<form") {
				t.Error("expected a labelled, local-only settings search")
			}
			for id, labels := range map[string][]string{
				"linear-setup":          {"課題", "Issue", "チーム", "接続確認"},
				"notification-settings": {"通知する重要度", "通知をまとめる間隔"},
				"slack-settings":        {"承認許可ユーザー", "App Token", "Slack User ID"},
				"poll-settings":         {"取得する重要度", "承認/却下機能"},
				"ai-evaluation":         {"評価する重要度", "Proxy endpoint"},
			} {
				_, target, _ := strings.Cut(directory, `href="#`+id+`"`)
				link, _, _ := strings.Cut(target, "</a>")
				for _, label := range labels {
					if !strings.Contains(link, label) {
						t.Errorf("missing search label %q for %s", label, id)
					}
				}
			}
			for _, link := range links.FindAllStringSubmatch(directory, -1) {
				if strings.Count(body, `id="`+link[1]+`" tabindex="-1"`) != 1 {
					t.Errorf("%s must target one focusable section", link[0])
				}
			}
			for id, visible := range map[string]bool{
				"linear-setup": true,
				"github-app":   true, "startup": true, "settings-all": true, "appearance": true, "monitor-targets": true, "rss-feeds": true,
				"poll-settings": true, "notification-settings": true, "slack-settings": true, "discord-settings": true,
				"ai-evaluation": true, "cli-paths": true, "settings-save": true,
				"codex-auth": provider == "codex", "sandbox-settings": provider != "hermes",
			} {
				if strings.Contains(directory, `href="#`+id+`"`) != visible {
					t.Errorf("link to %s should be present=%v", id, visible)
				}
			}
		})
	}
}

func TestSettingsListFiltersAndForms(t *testing.T) {
	srv, _, _ := newTestServer(t)
	res := httptest.NewRecorder()
	srv.handleSettings(res, httptest.NewRequest(http.MethodGet, "/settings", nil))
	body := res.Body.String()
	if res.Code != http.StatusOK {
		t.Fatalf("settings response status %d", res.Code)
	}
	for _, key := range []string{"targets", "feeds"} {
		for _, fragment := range []string{
			`for="filter-` + key + `"`, `id="filter-` + key + `"`,
			`aria-controls="list-` + key + `"`, `id="list-` + key + `"`,
		} {
			if strings.Count(body, fragment) != 1 {
				t.Errorf("missing or duplicate %s", fragment)
			}
		}
	}
	for _, pair := range [][2]string{
		{`action="/settings/targets/add"`, `id="list-targets"`},
		{`action="/settings/rss/add"`, `id="list-feeds"`},
	} {
		before, _, found := strings.Cut(body, pair[1])
		if !found || !strings.Contains(before, pair[0]) {
			t.Errorf("expected %s before %s", pair[0], pair[1])
		}
	}
	_, after, _ := strings.Cut(body, `action="/settings" class="settings-general">`)
	shared, _, ok := strings.Cut(after, "</form>")
	if !ok || !strings.Contains(shared, `id="settings-save"`) || !strings.Contains(shared, `id="slack-settings"`) ||
		!strings.Contains(shared, `id="ai-evaluation"`) || strings.Contains(shared, `type="search"`) {
		t.Error("shared settings must still submit together without local filters")
	}
}

func TestSettingsOffersLocalModelChecksOrRemoteInstructions(t *testing.T) {
	srv, _, _ := newTestServer(t)
	for _, local := range []bool{true, false} {
		req := httptest.NewRequest(http.MethodGet, "http://localhost:8999/settings", nil)
		req.RemoteAddr = "127.0.0.1:33000"
		if !local {
			req.Header.Set("X-Forwarded-Proto", "https")
		}
		w := httptest.NewRecorder()
		srv.handleSettings(w, req)
		body := w.Body.String()
		if w.Code != http.StatusOK || strings.Contains(body, `href="/settings/ai"`) != local ||
			strings.Contains(body, `href="#ai-setup"`) == local {
			t.Errorf("unexpected connection link for local=%t", local)
		}
	}
}
