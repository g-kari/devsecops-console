package web

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/config"
)

func TestSettingsActiveMonthsBodyValidation(t *testing.T) {
	for _, tc := range []struct {
		name   string
		query  string
		fields url.Values
		status int
		months int
	}{
		{"omitted retains value", "", url.Values{}, 303, 9},
		{"query only is not a form selection", "?active_months=0", url.Values{}, 303, 9},
		{"explicit zero disables filter", "", url.Values{"active_months": {"0"}}, 303, 0},
		{"explicit custom value", "", url.Values{"active_months": {"7"}}, 303, 7},
		{"body wins over query", "?active_months=0", url.Values{"active_months": {"5"}}, 303, 5},
		{"explicit empty", "", url.Values{"active_months": {""}}, 400, 9},
		{"negative", "", url.Values{"active_months": {"-1"}}, 400, 9},
		{"decimal", "", url.Values{"active_months": {"2.5"}}, 400, 9},
		{"not numeric", "", url.Values{"active_months": {"abc"}}, 400, 9},
		{"overflow", "", url.Values{"active_months": {"9999999999999999999999999999"}}, 400, 9},
		{"duplicate identical values", "", url.Values{"active_months": {"7", "7"}}, 400, 9},
		{"duplicate conflicting values", "", url.Values{"active_months": {"7", "0"}}, 400, 9},
		{"stale revision", "", url.Values{"active_months": {"0"}, "revision": {"123"}}, 409, 9},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, _, _ := newTestServer(t)
			*srv.cfg = *config.Defaults()
			srv.cfg.ActiveMonths = 9
			srv.cfgPath = filepath.Join(t.TempDir(), "config.yaml")
			if err := config.Save(srv.cfgPath, srv.cfg); err != nil {
				t.Fatal(err)
			}
			before, err := os.ReadFile(srv.cfgPath)
			if err != nil {
				t.Fatal(err)
			}
			revision := srv.cfg.ConfigRevision
			calls := 0
			var effective int
			srv.SetEvaluatorConfigChanged(func(cfg config.Config) {
				calls++
				effective = cfg.ActiveMonths
			})
			tc.fields.Set("notification_interval", "30m")
			req := httptest.NewRequest(http.MethodPost, "/settings"+tc.query, strings.NewReader(tc.fields.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			w := httptest.NewRecorder()
			srv.Handler().ServeHTTP(w, req)
			if w.Code != tc.status || srv.cfg.ActiveMonths != tc.months {
				t.Errorf("status=%d months=%d, want %d/%d", w.Code, srv.cfg.ActiveMonths, tc.status, tc.months)
			}
			if tc.status != http.StatusSeeOther {
				after, err := os.ReadFile(srv.cfgPath)
				if err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(before, after) || srv.cfg.ConfigRevision != revision || srv.cfg.NotificationInterval != time.Hour || calls != 0 {
					t.Error("rejection changed another setting, revision, saved file or callback")
				}
				return
			}
			saved, err := config.Load(srv.cfgPath)
			if err != nil {
				t.Fatal(err)
			}
			if calls != 1 || effective != tc.months || saved.ActiveMonths != tc.months || saved.ConfigRevision != revision+1 || saved.NotificationInterval != 30*time.Minute {
				t.Errorf("saved months=%d revision=%d interval=%s callback=%d/%d, want %d/%d/30m/1/%d",
					saved.ActiveMonths, saved.ConfigRevision, saved.NotificationInterval, calls, effective, tc.months, revision+1, tc.months)
			}
		})
	}
}

// Model the default value submitted by the actual HTML control, including
// the first-option fallback of the old select when no option is selected.
func renderedActiveMonths(t *testing.T, page string) string {
	t.Helper()
	input := regexp.MustCompile(`<input[^>]+name="active_months"[^>]*>`).FindString(page)
	if input == "" {
		return selectedSettingsValue(t, page, "active_months")
	}
	value := regexp.MustCompile(`value="([^"]*)"`).FindStringSubmatch(input)
	if len(value) != 2 {
		t.Fatal("active_months input missing saved value")
	}
	return value[1]
}

func TestSettingsActiveMonthsRenderedRoundTrip(t *testing.T) {
	for _, months := range []int{0, 1, 3, 6, 9, 12, 24} {
		t.Run(strconv.Itoa(months), func(t *testing.T) {
			srv, _, _ := newTestServer(t)
			*srv.cfg = *config.Defaults()
			srv.cfg.ActiveMonths = months
			srv.cfgPath = filepath.Join(t.TempDir(), "config.yaml")
			if err := config.Save(srv.cfgPath, srv.cfg); err != nil {
				t.Fatal(err)
			}
			page := httptest.NewRecorder()
			srv.Handler().ServeHTTP(page, httptest.NewRequest(http.MethodGet, "/settings", nil))
			if page.Code != http.StatusOK {
				t.Fatalf("settings page = %d", page.Code)
			}
			value := renderedActiveMonths(t, page.Body.String())
			if value != strconv.Itoa(months) {
				t.Errorf("rendered months=%q, want %d", value, months)
			}
			fields := url.Values{"active_months": {value}, "notification_interval": {"30m"}, "revision": {"0"}}
			req := httptest.NewRequest(http.MethodPost, "/settings", strings.NewReader(fields.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			w := httptest.NewRecorder()
			srv.Handler().ServeHTTP(w, req)
			if w.Code != http.StatusSeeOther {
				t.Fatalf("submitting rendered value returned %d", w.Code)
			}
			saved, err := config.Load(srv.cfgPath)
			if err != nil {
				t.Fatal(err)
			}
			if saved.ActiveMonths != months {
				t.Errorf("ordinary save changed configured scope: saved months=%d, want %d", saved.ActiveMonths, months)
			}
		})
	}
}
