package web

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/g-kari/dependabot-alert-notice/internal/config"
)

func newEvalLimitSettings(t *testing.T, initial int) (*Server, *http.Cookie, string) {
	t.Helper()
	srv, db, _ := newTestServer(t)
	t.Cleanup(func() { _ = db.Close() })
	srv.cfg = config.Defaults()
	srv.cfg.ConfigRevision = 4
	srv.cfg.Evaluator.MaxEvalPerPoll = initial
	srv.cfg.Evaluator.AutoEval = false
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
	t.Fatal("settings GET did not issue CSRF cookie")
	return nil, nil, ""
}

func postEvalLimitSettings(srv *Server, cookie *http.Cookie, path string, values url.Values) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(values.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if cookie != nil {
		r.AddCookie(cookie)
	}
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, r)
	return w
}

func TestSettingsEvalLimitForm(t *testing.T) {
	for _, tc := range []struct {
		saved int
		shown int
	}{
		{7, 7},
		{0, 0},
		{-3, -3},
	} {
		t.Run(strconv.Itoa(tc.saved), func(t *testing.T) {
			srv, cookie, page := newEvalLimitSettings(t, tc.saved)
			want := fmt.Sprintf(`id="eval_max_per_poll" name="eval_max_per_poll" value="%d"`, tc.shown)
			for _, needle := range []string{want, `for="eval_max_per_poll"`, "ターゲットごと", "0を指定すると10件", `name="csrf_token" value="` + cookie.Value + `"`} {
				if !strings.Contains(page, needle) {
					t.Errorf("settings page missing %q", needle)
				}
			}
			if tc.saved < 0 && !strings.Contains(page, "保存済みの値: -3") {
				t.Error("legacy negative setting not explained")
			}
			if srv.cfg.Evaluator.MaxEvalPerPoll != tc.saved {
				t.Fatal("GET changed saved setting")
			}
		})
	}
}

func TestSettingsEvalLimitSaveAndReload(t *testing.T) {
	for _, tc := range []struct {
		name   string
		path   string
		values []string
		want   int
	}{
		{"positive", "/settings", []string{"3"}, 3},
		{"zero_default", "/settings", []string{"0"}, 0},
		{"omitted", "/settings", nil, 7},
		{"query_not_setting", "/settings?eval_max_per_poll=99", nil, 7},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, cookie, _ := newEvalLimitSettings(t, 7)
			form := url.Values{"revision": {"4"}, "csrf_token": {cookie.Value}, "log_level": {"warn"}}
			if tc.values != nil {
				form["eval_max_per_poll"] = tc.values
			}
			var callbacks int
			var callbackLimit int
			srv.SetEvaluatorConfigChanged(func(cfg config.Config) {
				callbacks++
				callbackLimit = cfg.Evaluator.MaxEvalPerPoll
			})
			w := postEvalLimitSettings(srv, cookie, tc.path, form)
			if w.Code != http.StatusSeeOther {
				t.Fatalf("POST status = %d", w.Code)
			}
			snap, err := srv.ConfigurationSnapshot()
			if err != nil {
				t.Fatal(err)
			}
			if snap.Config.Evaluator.MaxEvalPerPoll != tc.want || snap.Config.Evaluator.AutoEval || snap.Config.ConfigRevision != 5 || snap.Config.LogLevel != "warn" {
				t.Errorf("effective settings = limit %d, auto %v, revision %d, log %s; want limit %d, auto false, revision 5, log warn", snap.Config.Evaluator.MaxEvalPerPoll, snap.Config.Evaluator.AutoEval, snap.Config.ConfigRevision, snap.Config.LogLevel, tc.want)
			}
			saved, err := config.Load(srv.cfgPath)
			if err != nil {
				t.Fatal(err)
			}
			if saved.Evaluator.MaxEvalPerPoll != tc.want || saved.Evaluator.AutoEval || saved.ConfigRevision != 5 {
				t.Errorf("reloaded limit %d, auto %v, revision %d; want limit %d, false, 5", saved.Evaluator.MaxEvalPerPoll, saved.Evaluator.AutoEval, saved.ConfigRevision, tc.want)
			}
			if callbacks != 1 || callbackLimit != tc.want {
				t.Errorf("save callbacks=%d limit=%d; want 1/%d", callbacks, callbackLimit, tc.want)
			}
		})
	}
}

func TestSettingsEvalLimitRejectsInvalidAndUnversionedBodies(t *testing.T) {
	for _, tc := range []struct {
		name     string
		path     string
		values   []string
		revision []string
		token    string
		status   int
	}{
		{"empty", "/settings", []string{""}, []string{"4"}, "valid", http.StatusBadRequest},
		{"negative", "/settings", []string{"-1"}, []string{"4"}, "valid", http.StatusBadRequest},
		{"plus_sign", "/settings", []string{"+1"}, []string{"4"}, "valid", http.StatusBadRequest},
		{"decimal", "/settings", []string{"1.5"}, []string{"4"}, "valid", http.StatusBadRequest},
		{"whitespace", "/settings", []string{" 3 "}, []string{"4"}, "valid", http.StatusBadRequest},
		{"non_ascii", "/settings", []string{"３"}, []string{"4"}, "valid", http.StatusBadRequest},
		{"overflow", "/settings", []string{"9999999999999999999999999999999"}, []string{"4"}, "valid", http.StatusBadRequest},
		{"duplicate", "/settings", []string{"3", "3"}, []string{"4"}, "valid", http.StatusBadRequest},
		{"ambiguous_query", "/settings?eval_max_per_poll=5", []string{"3"}, []string{"4"}, "valid", http.StatusBadRequest},
		{"missing_revision", "/settings", []string{"3"}, nil, "valid", http.StatusBadRequest},
		{"duplicate_revision", "/settings", []string{"3"}, []string{"4", "4"}, "valid", http.StatusBadRequest},
		{"query_revision", "/settings?revision=4", []string{"3"}, nil, "valid", http.StatusBadRequest},
		{"stale", "/settings", []string{"3"}, []string{"3"}, "valid", http.StatusConflict},
		{"missing_token", "/settings", []string{"3"}, []string{"4"}, "", http.StatusForbidden},
		{"wrong_token", "/settings", []string{"3"}, []string{"4"}, "wrong", http.StatusForbidden},
		{"duplicate_token", "/settings", []string{"3"}, []string{"4"}, "duplicate", http.StatusForbidden},
		{"missing_cookie", "/settings", []string{"3"}, []string{"4"}, "no_cookie", http.StatusForbidden},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, cookie, _ := newEvalLimitSettings(t, 7)
			before, err := os.ReadFile(srv.cfgPath)
			if err != nil {
				t.Fatal(err)
			}
			form := url.Values{"eval_max_per_poll": tc.values, "log_level": {"warn"}}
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
			var callbacks int
			srv.SetEvaluatorConfigChanged(func(config.Config) { callbacks++ })
			w := postEvalLimitSettings(srv, cookie, tc.path, form)
			if w.Code != tc.status {
				t.Errorf("POST status = %d, want %d", w.Code, tc.status)
			}
			after, err := os.ReadFile(srv.cfgPath)
			if err != nil {
				t.Fatal(err)
			}
			if string(after) != string(before) || srv.cfg.ConfigRevision != 4 || srv.cfg.LogLevel != "info" || srv.cfg.Evaluator.MaxEvalPerPoll != 7 || callbacks != 0 {
				t.Error("rejected evaluation-limit request changed configuration, stored file or callback")
			}
		})
	}
}

func TestSettingsEvalLimitLegacyNegative(t *testing.T) {
	for _, tc := range []struct {
		name   string
		value  string
		status int
		want   int
	}{
		{"preserve_exact", "-3", http.StatusSeeOther, -3},
		{"normalize_explicitly", "0", http.StatusSeeOther, 0},
		{"replace_positive", "4", http.StatusSeeOther, 4},
		{"different_negative", "-4", http.StatusBadRequest, -3},
		{"different_spelling", "-03", http.StatusBadRequest, -3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, cookie, page := newEvalLimitSettings(t, -3)
			if !strings.Contains(page, "保存済みの値: -3") || !strings.Contains(page, "現行の実効値: 10件") {
				t.Error("legacy raw and effective settings not distinguished")
			}
			w := postEvalLimitSettings(srv, cookie, "/settings", url.Values{
				"revision": {"4"}, "csrf_token": {cookie.Value}, "eval_max_per_poll": {tc.value}, "log_level": {"warn"},
			})
			if w.Code != tc.status {
				t.Errorf("POST status = %d, want %d", w.Code, tc.status)
			}
			saved, err := config.Load(srv.cfgPath)
			if err != nil {
				t.Fatal(err)
			}
			if srv.cfg.Evaluator.MaxEvalPerPoll != tc.want || saved.Evaluator.MaxEvalPerPoll != tc.want {
				t.Errorf("legacy limit effective config=%d saved=%d want=%d", srv.cfg.Evaluator.MaxEvalPerPoll, saved.Evaluator.MaxEvalPerPoll, tc.want)
			}
			if tc.status != http.StatusSeeOther && (srv.cfg.ConfigRevision != 4 || srv.cfg.LogLevel != "info") {
				t.Error("rejected legacy value changed other settings")
			}
		})
	}
}

func TestSettingsEvalLimitFailedSaveRollsBack(t *testing.T) {
	srv, cookie, _ := newEvalLimitSettings(t, 7)
	original := srv.cfgPath
	before, err := os.ReadFile(original)
	if err != nil {
		t.Fatal(err)
	}
	// A file cannot be used as the directory of an atomic save, including
	// when this test runs with elevated filesystem permissions.
	srv.cfgPath = filepath.Join(original, "config.yaml")
	var callbacks int
	srv.SetEvaluatorConfigChanged(func(config.Config) { callbacks++ })
	w := postEvalLimitSettings(srv, cookie, "/settings", url.Values{
		"revision": {"4"}, "csrf_token": {cookie.Value}, "eval_max_per_poll": {"3"}, "log_level": {"warn"},
	})
	if w.Code == http.StatusSeeOther || !strings.Contains(w.Body.String(), "設定の保存に失敗しました") {
		t.Errorf("save failure was not shown: status %d", w.Code)
	}
	after, err := os.ReadFile(original)
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != string(before) || srv.cfg.ConfigRevision != 4 || srv.cfg.LogLevel != "info" || srv.cfg.Evaluator.MaxEvalPerPoll != 7 || callbacks != 0 {
		t.Error("failed save did not preserve prior configuration")
	}
}
