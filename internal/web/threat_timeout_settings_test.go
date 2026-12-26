package web

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/config"
	"github.com/g-kari/dependabot-alert-notice/internal/webauth"
)

func newThreatTimeoutSettings(t *testing.T, initial time.Duration, enabled bool) (*Server, *http.Cookie, string) {
	t.Helper()
	srv, db, _ := newTestServer(t)
	t.Cleanup(func() { _ = db.Close() })
	srv.cfg = config.Defaults()
	srv.cfg.ConfigRevision = 4
	// Only inert fixture configuration; the threat scheduler and fetch
	// methods are never started by this test.
	srv.cfg.Threat.Enabled = enabled
	srv.cfg.Threat.Interval = 36 * time.Hour
	srv.cfg.Threat.Timeout = initial
	srv.cfg.Threat.KEVURL = "https://example.invalid/kev"
	srv.cfg.Threat.EPSSURL = "https://example.invalid/epss"
	srv.cfgPath = filepath.Join(t.TempDir(), "config.yaml")
	if err := config.Save(srv.cfgPath, srv.cfg); err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/settings", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("GET /settings = %d", w.Code)
	}
	for _, c := range w.Result().Cookies() {
		if c.Name == "csrf_token" && c.Value != "" {
			return srv, c, w.Body.String()
		}
	}
	t.Fatal("GET did not issue a CSRF cookie")
	return nil, nil, ""
}

func postThreatTimeoutSettings(srv *Server, cookie *http.Cookie, path string, values url.Values) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(values.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if cookie != nil {
		r.AddCookie(cookie)
	}
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, r)
	return w
}

func TestThreatTimeoutSettingsForm(t *testing.T) {
	for _, tc := range []struct {
		name    string
		saved   time.Duration
		shown   time.Duration
		enabled bool
	}{
		{"positive", 7 * time.Second, 7 * time.Second, true},
		{"zero_default", 0, 10 * time.Second, false},
		{"legacy_negative", -2 * time.Second, 10 * time.Second, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, cookie, page := newThreatTimeoutSettings(t, tc.saved, tc.enabled)
			if !strings.Contains(page, `href="#threat-timeout-settings"`) || !strings.Contains(page, `id="threat-timeout-settings"`) {
				t.Error("threat timeout settings navigation missing")
			}
			_, after, found := strings.Cut(page, `action="/settings/threat/timeout"`)
			form, _, end := strings.Cut(after, "</form>")
			if !found || !end {
				t.Fatal("dedicated threat timeout form missing")
			}
			if !strings.Contains(page, `for="threat-timeout"`) {
				t.Error("threat timeout label missing")
			}
			for _, needle := range []string{
				fmt.Sprintf(`id="threat-timeout" name="timeout" value="%s"`, tc.shown),
				`name="revision" value="4"`,
				`name="csrf_token" value="` + cookie.Value + `"`,
				"次回の取得から",
				"取得を開始しません",
			} {
				if !strings.Contains(form, needle) {
					t.Errorf("form missing %q", needle)
				}
			}
			if tc.saved <= 0 && (!strings.Contains(form, "保存済みの値: "+tc.saved.String()) || !strings.Contains(form, "実効値: 10s")) {
				t.Error("legacy raw timeout and effective default not distinguished")
			}
			if !tc.enabled && !strings.Contains(form, "収集は停止中") {
				t.Error("disabled collector state is not explained")
			}
			if srv.cfg.Threat.Timeout != tc.saved {
				t.Error("GET modified the timeout")
			}
		})
	}
}

func TestThreatTimeoutSettingsSaveAndReload(t *testing.T) {
	for _, tc := range []struct {
		name    string
		initial time.Duration
		input   string
		want    time.Duration
		enabled bool
	}{
		{"seconds_enabled", 7 * time.Second, "15s", 15 * time.Second, true},
		{"fraction_disabled", 7 * time.Second, "1.5s", 1500 * time.Millisecond, false},
		{"minutes", 7 * time.Second, "1m30s", 90 * time.Second, false},
		{"legacy_default_explicit", -2 * time.Second, "10s", 10 * time.Second, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, cookie, _ := newThreatTimeoutSettings(t, tc.initial, tc.enabled)
			before := srv.cfg.Threat
			form := url.Values{"timeout": {tc.input}, "revision": {"4"}, "csrf_token": {cookie.Value}}
			w := postThreatTimeoutSettings(srv, cookie, "/settings/threat/timeout", form)
			if w.Code != http.StatusSeeOther {
				t.Fatalf("POST = %d, want 303", w.Code)
			}
			if got := w.Header().Get("Location"); got != "/settings#threat-timeout-settings" {
				t.Errorf("redirect = %q", got)
			}
			want := before
			want.Timeout = tc.want
			snap, err := srv.ConfigurationSnapshot()
			if err != nil {
				t.Fatal(err)
			}
			saved, err := config.Load(srv.cfgPath)
			if err != nil {
				t.Fatal(err)
			}
			if snap.Config.Threat != want || snap.Config.ConfigRevision != 5 || saved.Threat != want || saved.ConfigRevision != 5 {
				t.Errorf("timeout save/reload or preservation failed: runtime %+v rev%d, saved %+v rev%d", snap.Config.Threat, snap.Config.ConfigRevision, saved.Threat, saved.ConfigRevision)
			}
			if snap.Config.LogLevel != "info" || snap.Config.Evaluator.AutoEval {
				t.Error("unrelated settings changed")
			}
			if len(srv.feedConfigChanged) != 0 {
				t.Error("timeout-only save signalled RSS scheduling")
			}
			// Reopening the settings should show the saved value without
			// claiming that a connection or a collector run has occurred.
			r := httptest.NewRequest(http.MethodGet, "/settings", nil)
			r.AddCookie(cookie)
			w = httptest.NewRecorder()
			srv.Handler().ServeHTTP(w, r)
			if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), fmt.Sprintf(`id="threat-timeout" name="timeout" value="%s"`, tc.want)) {
				t.Error("reopened form did not display saved timeout")
			}
		})
	}
}

func TestThreatTimeoutSettingsRejectsInvalidAndUnversionedForms(t *testing.T) {
	for _, tc := range []struct {
		name     string
		path     string
		values   []string
		revision []string
		token    string
		extra    string
		status   int
	}{
		{"missing", "/settings/threat/timeout", nil, []string{"4"}, "valid", "", http.StatusBadRequest},
		{"empty", "/settings/threat/timeout", []string{""}, []string{"4"}, "valid", "", http.StatusBadRequest},
		{"negative", "/settings/threat/timeout", []string{"-2s"}, []string{"4"}, "valid", "", http.StatusBadRequest},
		{"zero", "/settings/threat/timeout", []string{"0s"}, []string{"4"}, "valid", "", http.StatusBadRequest},
		{"unit_missing", "/settings/threat/timeout", []string{"5"}, []string{"4"}, "valid", "", http.StatusBadRequest},
		{"invalid", "/settings/threat/timeout", []string{"tomorrow"}, []string{"4"}, "valid", "", http.StatusBadRequest},
		{"whitespace", "/settings/threat/timeout", []string{" 5s "}, []string{"4"}, "valid", "", http.StatusBadRequest},
		{"overflow", "/settings/threat/timeout", []string{"999999999999999999999999h"}, []string{"4"}, "valid", "", http.StatusBadRequest},
		{"duplicate", "/settings/threat/timeout", []string{"5s", "5s"}, []string{"4"}, "valid", "", http.StatusBadRequest},
		{"query_only", "/settings/threat/timeout?timeout=5s", nil, []string{"4"}, "valid", "", http.StatusBadRequest},
		{"ambiguous_query", "/settings/threat/timeout?timeout=6s", []string{"5s"}, []string{"4"}, "valid", "", http.StatusBadRequest},
		{"missing_revision", "/settings/threat/timeout", []string{"5s"}, nil, "valid", "", http.StatusBadRequest},
		{"duplicate_revision", "/settings/threat/timeout", []string{"5s"}, []string{"4", "4"}, "valid", "", http.StatusBadRequest},
		{"stale", "/settings/threat/timeout", []string{"5s"}, []string{"3"}, "valid", "", http.StatusConflict},
		{"missing_token", "/settings/threat/timeout", []string{"5s"}, []string{"4"}, "", "", http.StatusForbidden},
		{"wrong_token", "/settings/threat/timeout", []string{"5s"}, []string{"4"}, "wrong", "", http.StatusForbidden},
		{"duplicate_token", "/settings/threat/timeout", []string{"5s"}, []string{"4"}, "duplicate", "", http.StatusForbidden},
		{"missing_cookie", "/settings/threat/timeout", []string{"5s"}, []string{"4"}, "no_cookie", "", http.StatusForbidden},
		{"unrelated_field", "/settings/threat/timeout", []string{"5s"}, []string{"4"}, "valid", "enabled", http.StatusBadRequest},
		{"url_field", "/settings/threat/timeout", []string{"5s"}, []string{"4"}, "valid", "kev_url", http.StatusBadRequest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, cookie, _ := newThreatTimeoutSettings(t, 7*time.Second, false)
			before, err := os.ReadFile(srv.cfgPath)
			if err != nil {
				t.Fatal(err)
			}
			old := srv.cfg.Threat
			form := url.Values{}
			if tc.values != nil {
				form["timeout"] = tc.values
			}
			if tc.revision != nil {
				form["revision"] = tc.revision
			}
			switch tc.token {
			case "valid", "no_cookie":
				form.Set("csrf_token", cookie.Value)
			case "duplicate":
				form["csrf_token"] = []string{cookie.Value, cookie.Value}
			case "wrong":
				form.Set("csrf_token", "incorrect")
			}
			if tc.token == "no_cookie" {
				cookie = nil
			}
			if tc.extra != "" {
				form.Set(tc.extra, "true")
			}
			w := postThreatTimeoutSettings(srv, cookie, tc.path, form)
			if w.Code != tc.status {
				t.Errorf("POST = %d, want %d", w.Code, tc.status)
			}
			after, err := os.ReadFile(srv.cfgPath)
			if err != nil {
				t.Fatal(err)
			}
			if string(after) != string(before) || srv.cfg.Threat != old || srv.cfg.ConfigRevision != 4 {
				t.Error("rejected timeout-only save mutated configuration")
			}
		})
	}
}

func TestThreatTimeoutSettingsFailedSavePreservesState(t *testing.T) {
	srv, cookie, _ := newThreatTimeoutSettings(t, 7*time.Second, false)
	original := srv.cfgPath
	before, err := os.ReadFile(original)
	if err != nil {
		t.Fatal(err)
	}
	old := srv.cfg.Threat
	srv.cfgPath = filepath.Join(original, "config.yaml")
	w := postThreatTimeoutSettings(srv, cookie, "/settings/threat/timeout", url.Values{
		"timeout": {"8s"}, "revision": {"4"}, "csrf_token": {cookie.Value},
	})
	if w.Code != http.StatusInternalServerError {
		t.Errorf("failed save POST = %d, want 500", w.Code)
	}
	after, err := os.ReadFile(original)
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != string(before) || srv.cfg.Threat != old || srv.cfg.ConfigRevision != 4 {
		t.Error("failed timeout save changed configuration")
	}
}

func TestThreatTimeoutSettingsProtectedCompositionRemainsDenied(t *testing.T) {
	srv, _, _ := newThreatTimeoutSettings(t, 7*time.Second, false)
	f := newAccessFixture(t, "console", webauth.Admin)
	before := srv.cfg.Threat
	r := f.request(http.MethodPost, "/settings/threat/timeout", url.Values{
		"timeout": {"5s"}, "revision": {"4"}, "csrf_token": {f.session.token()},
	})
	serveAccess(t, srv.protectedHandler(srv.routes(), f.gate), r, http.StatusForbidden)
	if srv.cfg.Threat != before || srv.cfg.ConfigRevision != 4 {
		t.Error("protected composition allowed local timeout change")
	}
}

func TestThreatTimeoutSettingsCrossOriginDenied(t *testing.T) {
	srv, cookie, _ := newThreatTimeoutSettings(t, 7*time.Second, false)
	before := srv.cfg.Threat
	form := url.Values{"timeout": {"5s"}, "revision": {"4"}, "csrf_token": {cookie.Value}}
	r := httptest.NewRequest(http.MethodPost, "/settings/threat/timeout", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Origin", "https://other.invalid")
	r.Header.Set("Sec-Fetch-Site", "cross-site")
	r.AddCookie(cookie)
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, r)
	if w.Code != http.StatusForbidden {
		t.Errorf("cross-origin POST = %d, want 403", w.Code)
	}
	if srv.cfg.Threat != before || srv.cfg.ConfigRevision != 4 {
		t.Error("cross-origin timeout request mutated configuration")
	}
}
