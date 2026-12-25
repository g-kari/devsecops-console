package web

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/config"
)

func TestSettingsSavePartialFields(t *testing.T) {
	for _, tc := range []struct {
		name         string
		query        string
		fields       url.Values
		wantStatus   int
		wantSeverity string
		wantAuto     bool
	}{
		{"unrelated update retains both settings", "", url.Values{}, 303, "high", true},
		{"query parameters do not submit body fields", "?fetch_min_severity=&auto_eval=false", url.Values{}, 303, "high", true},
		{"explicit all and off", "", url.Values{"fetch_min_severity": {""}, "auto_eval": {"false"}}, 303, "", false},
		{"isolated explicit false retains severity", "", url.Values{"auto_eval": {"false"}}, 303, "high", false},
		{"isolated explicit severity retains auto evaluation", "", url.Values{"fetch_min_severity": {"critical"}}, 303, "critical", true},
		{"explicit off and severity despite query values", "?fetch_min_severity=low&auto_eval=true", url.Values{"fetch_min_severity": {"medium"}, "auto_eval": {"false"}}, 303, "medium", false},
		{"invalid severity rejects entire request", "", url.Values{"fetch_min_severity": {"unknown"}, "auto_eval": {"false"}}, 400, "high", true},
		{"empty auto value rejects entire request", "", url.Values{"fetch_min_severity": {"critical"}, "auto_eval": {""}}, 400, "high", true},
		{"invalid auto value rejects entire request", "", url.Values{"auto_eval": {"invalid"}}, 400, "high", true},
		{"duplicate severity rejects entire request", "", url.Values{"fetch_min_severity": {"high", "high"}}, 400, "high", true},
		{"duplicate auto values reject entire request", "", url.Values{"auto_eval": {"false", "true"}}, 400, "high", true},
		{"stale revision rejects entire request", "", url.Values{"revision": {"1"}, "fetch_min_severity": {""}, "auto_eval": {"false"}}, 409, "high", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, _, _ := newTestServer(t)
			srv.cfg.PollInterval = config.Defaults().PollInterval
			srv.cfg.NotificationInterval = time.Hour
			srv.cfg.FetchMinSeverity = "high"
			srv.cfg.Evaluator.AutoEval = true
			srv.cfgPath = filepath.Join(t.TempDir(), "config.yaml")
			if err := config.Save(srv.cfgPath, srv.cfg); err != nil {
				t.Fatal(err)
			}
			before, err := os.ReadFile(srv.cfgPath)
			if err != nil {
				t.Fatal(err)
			}
			revision := srv.cfg.ConfigRevision
			callbackCount := 0
			var effective config.Config
			srv.SetEvaluatorConfigChanged(func(cfg config.Config) {
				callbackCount++
				effective = cfg
			})
			tc.fields.Set("notification_interval", "30m")
			req := httptest.NewRequest(http.MethodPost, "/settings"+tc.query, strings.NewReader(tc.fields.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			w := httptest.NewRecorder()
			srv.Handler().ServeHTTP(w, req)

			if w.Code != tc.wantStatus {
				t.Errorf("status = %d, want %d", w.Code, tc.wantStatus)
			}
			if srv.cfg.FetchMinSeverity != tc.wantSeverity || srv.cfg.Evaluator.AutoEval != tc.wantAuto {
				t.Errorf("memory severity=%q auto=%v; want %q/%v", srv.cfg.FetchMinSeverity, srv.cfg.Evaluator.AutoEval, tc.wantSeverity, tc.wantAuto)
			}
			if tc.wantStatus != http.StatusSeeOther {
				after, err := os.ReadFile(srv.cfgPath)
				if err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(before, after) || srv.cfg.ConfigRevision != revision || srv.cfg.NotificationInterval != time.Hour || callbackCount != 0 {
					t.Error("rejected request changed another setting, revision or saved file")
				}
				return
			}
			if callbackCount != 1 || effective.FetchMinSeverity != tc.wantSeverity || effective.Evaluator.AutoEval != tc.wantAuto {
				t.Errorf("callback count=%d severity=%q auto=%v; want 1/%q/%v", callbackCount, effective.FetchMinSeverity, effective.Evaluator.AutoEval, tc.wantSeverity, tc.wantAuto)
			}
			saved, err := config.Load(srv.cfgPath)
			if err != nil {
				t.Fatal(err)
			}
			if saved.FetchMinSeverity != tc.wantSeverity || saved.Evaluator.AutoEval != tc.wantAuto || saved.NotificationInterval != 30*time.Minute || saved.ConfigRevision != revision+1 {
				t.Errorf("saved severity=%q auto=%v interval=%s revision=%d; want %q/%v/30m/%d", saved.FetchMinSeverity, saved.Evaluator.AutoEval, saved.NotificationInterval, saved.ConfigRevision, tc.wantSeverity, tc.wantAuto, revision+1)
			}
		})
	}
}

// Read the actual rendered choice, including the first-option fallback when
// a saved value has no matching option. This models submission of a select
// in the normal settings form; it does not require a live browser or network.
func selectedSettingsValue(t *testing.T, page, field string) string {
	t.Helper()
	selectPattern := regexp.MustCompile(`(?s)<select[^>]+name="` + regexp.QuoteMeta(field) + `"[^>]*>(.*?)</select>`)
	selectMatch := selectPattern.FindStringSubmatch(page)
	if len(selectMatch) != 2 {
		t.Fatalf("settings select %q missing", field)
	}
	options := regexp.MustCompile(`<option\s+value="([^"]*)"\s*(selected)?\s*>`).FindAllStringSubmatch(selectMatch[1], -1)
	if len(options) == 0 {
		t.Fatalf("settings select %q has no options", field)
	}
	for _, option := range options {
		if option[2] == "selected" {
			return option[1]
		}
	}
	return options[0][1]
}

func TestSettingsSaveRenderedFetchSeveritySelection(t *testing.T) {
	for _, severity := range []string{"", "low", "medium", "high", "critical"} {
		t.Run("severity="+severity, func(t *testing.T) {
			srv, _, _ := newTestServer(t)
			srv.cfg = config.Defaults()
			srv.cfg.FetchMinSeverity = severity
			srv.cfg.Evaluator.AutoEval = true
			srv.cfgPath = filepath.Join(t.TempDir(), "config.yaml")
			if err := config.Save(srv.cfgPath, srv.cfg); err != nil {
				t.Fatal(err)
			}

			page := httptest.NewRecorder()
			srv.Handler().ServeHTTP(page, httptest.NewRequest(http.MethodGet, "/settings", nil))
			if page.Code != http.StatusOK {
				t.Fatalf("settings page = %d", page.Code)
			}
			renderedSeverity := selectedSettingsValue(t, page.Body.String(), "fetch_min_severity")
			renderedAuto := selectedSettingsValue(t, page.Body.String(), "auto_eval")
			if renderedSeverity != severity || renderedAuto != "true" {
				t.Errorf("rendered severity=%q auto=%q; want %q/true", renderedSeverity, renderedAuto, severity)
			}

			// A full general-settings save sends both explicit select values.
			fields := url.Values{
				"fetch_min_severity":    {renderedSeverity},
				"auto_eval":             {renderedAuto},
				"poll_interval":         {srv.cfg.PollInterval.String()},
				"notification_interval": {srv.cfg.NotificationInterval.String()},
				"log_level":             {srv.cfg.LogLevel},
				"claude_path":           {srv.cfg.ClaudePath},
				"codex_path":            {srv.cfg.CodexPath},
				"gh_path":               {srv.cfg.GhPath},
				"disable_approval":      {"false"},
				"active_months":         {"0"},
				"notify_min_severity":   {srv.cfg.NotifyMinSeverity},
				"eval_provider":         {srv.cfg.Evaluator.Provider},
				"sandbox_enabled":       {"true"},
				"sandbox_runtime":       {srv.cfg.Evaluator.Sandbox.Runtime},
				"sandbox_timeout":       {srv.cfg.Evaluator.Sandbox.Timeout.String()},
				"revision":              {"0"},
			}
			req := httptest.NewRequest(http.MethodPost, "/settings", strings.NewReader(fields.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			w := httptest.NewRecorder()
			srv.Handler().ServeHTTP(w, req)
			if w.Code != http.StatusSeeOther {
				t.Fatalf("submit rendered values returned %d: %s", w.Code, w.Body.String())
			}
			saved, err := config.Load(srv.cfgPath)
			if err != nil {
				t.Fatal(err)
			}
			if saved.FetchMinSeverity != severity || !saved.Evaluator.AutoEval {
				t.Errorf("saved severity=%q auto=%v; want %q/true", saved.FetchMinSeverity, saved.Evaluator.AutoEval, severity)
			}
		})
	}
}
