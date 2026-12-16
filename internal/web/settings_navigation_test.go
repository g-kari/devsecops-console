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
				"appearance": true, "monitor-targets": true, "rss-feeds": true,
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
