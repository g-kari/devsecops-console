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

	"github.com/g-kari/dependabot-alert-notice/internal/config"
)

func newWebPortSettingsFixture(t *testing.T, startup, configured int) *Server {
	t.Helper()
	_, db, merger := newTestServer(t)
	t.Cleanup(func() { _ = db.Close() })
	cfg := config.Defaults()
	cfg.Web.Host = "127.0.0.1"
	cfg.Web.Port = startup
	cfg.ConfigRevision = 4
	path := filepath.Join(t.TempDir(), "config.yaml")
	srv := New(cfg, path, db, merger)
	// Simulate the existing startup-bound setting being changed in the
	// configuration, without ever starting or rebinding a listener.
	cfg.Web.Port = configured
	if err := config.Save(path, cfg); err != nil {
		t.Fatal(err)
	}
	return srv
}

func assertWebPortReadOnly(t *testing.T, page string, configured, startup int, mismatch bool) {
	t.Helper()
	if !strings.Contains(page, `id="web-port-summary"`) {
		t.Fatal("Web UI startup port summary missing")
	}
	_, after, _ := strings.Cut(page, `id="web-port-summary"`)
	row, _, found := strings.Cut(after, "</tr>")
	if !found {
		t.Fatal("Web UI startup port summary row incomplete")
	}
	format := func(port int) string {
		if port == 0 {
			return "0（自動割当）"
		}
		return fmt.Sprint(port)
	}
	for _, needle := range []string{
		"現在の設定値",
		"プロセス起動時の構成",
		`id="web-port-configured">` + format(configured),
		`id="web-port-startup">` + format(startup),
		"実際の待受状態・疎通は未確認",
		"この画面では変更しません",
	} {
		if !strings.Contains(row, needle) {
			t.Errorf("startup port summary missing %q", needle)
		}
	}
	if mismatch && !strings.Contains(row, "ポート設定の反映には再起動が必要") {
		t.Error("configured/startup port mismatch not explained")
	}
	if !mismatch && !strings.Contains(row, "ポート設定の差分なし") {
		t.Error("matching port values not distinguished")
	}
	for _, forbidden := range []string{"<input", "<select", "<button", "<form", "http://", "127.0.0.1"} {
		if strings.Contains(row, forbidden) {
			t.Errorf("read-only port summary contains control or address %q", forbidden)
		}
	}
}

func TestWebPortSettingsShowConfiguredAndStartupPort(t *testing.T) {
	for _, tc := range []struct {
		name                string
		startup, configured int
	}{
		{"same_port", 8999, 8999},
		{"restart_required", 8999, 9000},
		{"auto_port", 0, 0},
		{"auto_to_explicit", 0, 8999},
		{"explicit_to_auto", 8999, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := newWebPortSettingsFixture(t, tc.startup, tc.configured)
			before, err := os.ReadFile(srv.cfgPath)
			if err != nil {
				t.Fatal(err)
			}
			w := httptest.NewRecorder()
			srv.Handler().ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/settings", nil))
			if w.Code != http.StatusOK {
				t.Fatalf("settings GET = %d", w.Code)
			}
			assertWebPortReadOnly(t, w.Body.String(), tc.configured, tc.startup, tc.startup != tc.configured)
			after, err := os.ReadFile(srv.cfgPath)
			if err != nil {
				t.Fatal(err)
			}
			if string(after) != string(before) || srv.cfg.ConfigRevision != 4 || srv.cfg.Web.Port != tc.configured || srv.port != tc.startup || srv.server != nil {
				t.Error("read-only settings GET changed config or started listener")
			}
		})
	}
}

func TestWebPortSettingsOrdinarySavePreservesPort(t *testing.T) {
	srv := newWebPortSettingsFixture(t, 8999, 9000)
	form := url.Values{"revision": {"4"}, "log_level": {"warn"}, "web_port": {"12345"}}
	r := httptest.NewRequest(http.MethodPost, "/settings", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, r)
	if w.Code != http.StatusSeeOther {
		t.Fatalf("settings POST = %d", w.Code)
	}
	saved, err := config.Load(srv.cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if srv.cfg.Web.Port != 9000 || srv.port != 8999 || saved.Web.Port != 9000 || saved.LogLevel != "warn" || saved.ConfigRevision != 5 || srv.server != nil {
		t.Fatal("ordinary settings save changed startup-bound port or failed to save unrelated value")
	}
	w = httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/settings", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("reopened settings GET = %d", w.Code)
	}
	assertWebPortReadOnly(t, w.Body.String(), 9000, 8999, true)
}

func TestWebPortSettingsSaveFailureStillShowsStartupPort(t *testing.T) {
	srv := newWebPortSettingsFixture(t, 8999, 9000)
	original := srv.cfgPath
	before, err := os.ReadFile(original)
	if err != nil {
		t.Fatal(err)
	}
	// Existing file used as a directory reliably forces the save to fail.
	srv.cfgPath = filepath.Join(original, "config.yaml")
	form := url.Values{"revision": {"4"}, "log_level": {"warn"}}
	r := httptest.NewRequest(http.MethodPost, "/settings", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, r)
	if w.Code == http.StatusSeeOther || !strings.Contains(w.Body.String(), "設定の保存に失敗しました") {
		t.Fatalf("settings error response not shown, code %d", w.Code)
	}
	assertWebPortReadOnly(t, w.Body.String(), 9000, 8999, true)
	after, err := os.ReadFile(original)
	if err != nil {
		t.Fatal(err)
	}
	if string(before) != string(after) || srv.cfg.Web.Port != 9000 || srv.port != 8999 || srv.cfg.ConfigRevision != 4 || srv.cfg.LogLevel != "info" || srv.server != nil {
		t.Error("failed settings save changed configuration or started listener")
	}
}
