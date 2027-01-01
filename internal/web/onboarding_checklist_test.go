package web

import (
	"github.com/g-kari/dependabot-alert-notice/internal/config"
	"net/http"
	"strings"
	"testing"
)

func TestOnboardingChecklistReadOnlyEntryPoints(t *testing.T) {
	for _, tc := range []struct {
		name    string
		targets []config.Target
		want    string
	}{
		{"unset", nil, "設定に対象なし"},
		{"empty", []config.Target{}, "設定に対象なし"},
		{"configured", []config.Target{{Owner: "example", Repo: "repo"}}, "設定に記載あり・未検証"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, db := newFindingsAPITestServer(t)
			s.cfg.Targets = tc.targets
			before := nativeSnapshot(t, db)
			body := findingsAPIRequest(t, s, http.MethodGet, "/settings", 200).Body.String()
			_, after, ok := strings.Cut(body, `id="first-run-checklist"`)
			section, _, end := strings.Cut(after, "</details>")
			if !ok || !end {
				t.Fatal("checklist absent")
			}
			for _, want := range []string{tc.want, "未確認", "未検証", "正常・検出ゼロ", "取得失敗", "自動実行せず", "前回の成功のみ", "href=\"#monitor-targets\"", "href=\"#github-app\"", "href=\"/settings/connectivity\"", "href=\"/integrations/coverage\"", "href=\"/integrations/inventory\"", "href=\"/findings\""} {
				if !strings.Contains(section, want) {
					t.Errorf("checklist missing %q", want)
				}
			}
			if strings.Contains(section, "<form") || strings.Contains(section, "<script") || strings.Contains(section, "<button") {
				t.Fatal("checklist must remain informational")
			}
			body = nativeConsoleRequest(t, s, http.MethodGet, "/security", 200)
			if !strings.Contains(body, `href="/settings#first-run-checklist"`) {
				t.Fatal("empty overview checklist link missing")
			}
			if nativeSnapshot(t, db) != before {
				t.Fatal("checklist changed persistent records")
			}
		})
	}
}
