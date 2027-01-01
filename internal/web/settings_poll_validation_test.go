package web

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/config"
	"gopkg.in/yaml.v3"
)

func TestSettingsSavePollIntervalValidation(t *testing.T) {
	for _, tc := range []struct {
		name     string
		values   []string
		query    string
		revision string
		code     int
		want     time.Duration
	}{
		{"blank", []string{""}, "", "7", 400, 30 * time.Minute},
		{"whitespace", []string{" "}, "", "7", 400, 30 * time.Minute},
		{"malformed", []string{"not-a-duration"}, "", "7", 400, 30 * time.Minute},
		{"zero", []string{"0s"}, "", "7", 400, 30 * time.Minute},
		{"negative", []string{"-5m"}, "", "7", 400, 30 * time.Minute},
		{"overflow", []string{"2562048h"}, "", "7", 400, 30 * time.Minute},
		{"multiple", []string{"5m", "10m"}, "", "7", 400, 30 * time.Minute},
		{"body-and-query", []string{"5m"}, "?poll_interval=10m", "7", 400, 30 * time.Minute},
		{"stale", []string{"bad"}, "", "6", 409, 30 * time.Minute},
		{"omitted", nil, "", "7", 303, 30 * time.Minute},
		{"valid", []string{"5m"}, "", "7", 303, 5 * time.Minute},
		{"compound", []string{"1h30m"}, "", "7", 303, 90 * time.Minute},
		{"valid-query", nil, "?poll_interval=2m", "7", 303, 2 * time.Minute},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, _, _ := newTestServer(t)
			srv.cfg.PollInterval = 30 * time.Minute
			srv.cfg.NotificationInterval = time.Hour
			srv.cfg.ConfigRevision = 7
			srv.cfg.LogLevel = "info"
			srv.cfgPath = filepath.Join(t.TempDir(), "config.yaml")
			if err := config.Save(srv.cfgPath, srv.cfg); err != nil {
				t.Fatal(err)
			}
			before, err := os.ReadFile(srv.cfgPath)
			if err != nil {
				t.Fatal(err)
			}
			beforeCfg, err := yaml.Marshal(srv.cfg)
			if err != nil {
				t.Fatal(err)
			}
			callbacks := 0
			srv.SetEvaluatorConfigChanged(func(config.Config) { callbacks++ })
			form := url.Values{"revision": {tc.revision}, "notification_interval": {"45m"}, "log_level": {"warn"}}
			if tc.values != nil {
				form["poll_interval"] = tc.values
			}
			req := httptest.NewRequest(http.MethodPost, "/settings"+tc.query, strings.NewReader(form.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			w := httptest.NewRecorder()
			srv.Handler().ServeHTTP(w, req)
			if w.Code != tc.code || srv.cfg.PollInterval != tc.want {
				t.Errorf("status=%d poll=%s want %d %s", w.Code, srv.cfg.PollInterval, tc.code, tc.want)
			}
			after, err := os.ReadFile(srv.cfgPath)
			if err != nil {
				t.Fatal(err)
			}
			if tc.code != 303 {
				afterCfg, err := yaml.Marshal(srv.cfg)
				if err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(before, after) || !bytes.Equal(beforeCfg, afterCfg) || srv.cfg.ConfigRevision != 7 || callbacks != 0 {
					t.Fatal("rejected form changed configuration, persisted file, revision or callback")
				}
				if tc.code == 400 && !strings.Contains(w.Body.String(), "監視間隔") {
					t.Errorf("missing poll input error: %s", w.Body.String())
				}
				return
			}
			var saved config.Config
			if err := yaml.Unmarshal(after, &saved); err != nil {
				t.Fatal(err)
			}
			if callbacks != 1 || saved.PollInterval != tc.want || saved.ConfigRevision != 8 || saved.NotificationInterval != 45*time.Minute || saved.LogLevel != "warn" {
				t.Fatal("valid form not saved and applied as expected")
			}
		})
	}
}
