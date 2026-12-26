package web

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/g-kari/dependabot-alert-notice/internal/config"
)

func newWebHostSettingsFixture(t *testing.T, startup, configured string) *Server {
	t.Helper()
	_, db, merger := newTestServer(t)
	t.Cleanup(func() { _ = db.Close() })
	cfg := config.Defaults()
	cfg.Web.Host = startup
	cfg.Web.Port = 8999
	cfg.ConfigRevision = 4
	path := filepath.Join(t.TempDir(), "config.yaml")
	srv := New(cfg, path, db, merger)
	// Deliberately change only the saved configuration after construction.
	// No listener is started, and even invalid fixture data is never bound.
	cfg.Web.Host = configured
	if err := config.Save(path, cfg); err != nil {
		t.Fatal(err)
	}
	return srv
}

func assertWebHostReadOnly(t *testing.T, page, configured, startup, comparison string, forbidden ...string) {
	t.Helper()
	_, after, found := strings.Cut(page, `id="web-host-summary"`)
	if !found {
		t.Fatal("Web UI startup host summary missing")
	}
	row, _, found := strings.Cut(after, "</tr>")
	if !found {
		t.Fatal("Web UI startup host summary incomplete")
	}
	for _, needle := range []string{
		"現在の設定値（区分）",
		"プロセス起動時の構成（区分）",
		`id="web-host-configured">` + configured,
		`id="web-host-startup">` + startup,
		comparison,
		"実際の待受状態・名前解決・公開範囲は未確認",
		"この画面では変更しません",
	} {
		if !strings.Contains(row, needle) {
			t.Errorf("startup host summary missing %q", needle)
		}
	}
	for _, value := range append([]string{"<input", "<select", "<button", "<form", "http://", "https://"}, forbidden...) {
		if value != "" && strings.Contains(row, value) {
			t.Errorf("read-only host summary contains raw address or control %q", value)
		}
	}
}

func TestWebHostSettingsShowConfiguredAndStartupClasses(t *testing.T) {
	for _, tc := range []struct {
		name, startup, configured, startupLabel, configuredLabel, comparison string
	}{
		{"blank", "", "", "全インターフェース指定（空欄）", "全インターフェース指定（空欄）", "ホスト設定の差分なし"},
		{"wildcard_ipv4", "0.0.0.0", "0.0.0.0", "全インターフェース指定（IPv4）", "全インターフェース指定（IPv4）", "ホスト設定の差分なし"},
		{"wildcard_ipv6", "::", "::", "全インターフェース指定（IPv6）", "全インターフェース指定（IPv6）", "ホスト設定の差分なし"},
		{"hostname", "localhost", "localhost", "ローカル名指定（名前解決未確認）", "ローカル名指定（名前解決未確認）", "ホスト設定の差分なし"},
		{"literal_vs_name", "localhost", "127.0.0.1", "ローカル名指定（名前解決未確認）", "ループバックIP指定（IPv4）", "ホスト設定の反映には再起動が必要"},
		{"loopback_ipv6", "::1", "::1", "ループバックIP指定（IPv6）", "ループバックIP指定（IPv6）", "ホスト設定の差分なし"},
		{"distinct_same_class", "192.0.2.10", "192.0.2.11", "特定IP指定（IPv4）", "特定IP指定（IPv4）", "ホスト設定の反映には再起動が必要"},
		{"canonical_ipv6", "2001:0db8:0:0:0:0:0:1", "2001:db8::1", "特定IP指定（IPv6）", "特定IP指定（IPv6）", "ホスト設定の差分なし"},
		{"mapped_is_distinct", "192.0.2.10", "::ffff:192.0.2.10", "特定IP指定（IPv4）", "IPv4射影IPv6指定", "ホスト設定の反映には再起動が必要"},
		{"blank_vs_wildcard", "", "0.0.0.0", "全インターフェース指定（空欄）", "全インターフェース指定（IPv4）", "ホスト設定の反映には再起動が必要"},
		{"invalid_configured", "127.0.0.1", "private.invalid", "ループバックIP指定（IPv4）", "未確認（未対応の設定値）", "ホスト設定の差分は未確認"},
		{"invalid_startup", "private.invalid", "::1", "未確認（未対応の設定値）", "ループバックIP指定（IPv6）", "ホスト設定の差分は未確認"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := newWebHostSettingsFixture(t, tc.startup, tc.configured)
			captured := srv.address
			before, err := os.ReadFile(srv.cfgPath)
			if err != nil {
				t.Fatal(err)
			}
			w := httptest.NewRecorder()
			srv.Handler().ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/settings", nil))
			if w.Code != http.StatusOK {
				t.Fatalf("settings GET = %d", w.Code)
			}
			assertWebHostReadOnly(t, w.Body.String(), tc.configuredLabel, tc.startupLabel, tc.comparison, tc.startup, tc.configured)
			after, err := os.ReadFile(srv.cfgPath)
			if err != nil {
				t.Fatal(err)
			}
			if string(after) != string(before) || srv.cfg.ConfigRevision != 4 || srv.cfg.Web.Host != tc.configured || srv.address != captured || srv.server != nil {
				t.Error("read-only host GET changed the saved configuration or started listener")
			}
		})
	}
}

func TestWebHostSettingsUnknownCapturedAddress(t *testing.T) {
	srv := newWebHostSettingsFixture(t, "::1", "::1")
	srv.address = "invalid-captured-address"
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/settings", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("settings GET = %d", w.Code)
	}
	assertWebHostReadOnly(t, w.Body.String(), "ループバックIP指定（IPv6）", "未確認", "ホスト設定の差分は未確認", "::1", "invalid-captured-address")
}

func TestWebHostSettingsOrdinarySavePreservesHost(t *testing.T) {
	srv := newWebHostSettingsFixture(t, "127.0.0.1", "192.0.2.10")
	captured := srv.address
	form := url.Values{"revision": {"4"}, "log_level": {"warn"}, "web_host": {"0.0.0.0"}}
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
	if srv.cfg.Web.Host != "192.0.2.10" || srv.address != captured || saved.Web.Host != "192.0.2.10" || saved.LogLevel != "warn" || saved.ConfigRevision != 5 || srv.server != nil {
		t.Fatal("ordinary settings save changed startup-bound host or failed to save unrelated value")
	}
	w = httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/settings", nil))
	assertWebHostReadOnly(t, w.Body.String(), "特定IP指定（IPv4）", "ループバックIP指定（IPv4）", "ホスト設定の反映には再起動が必要", "192.0.2.10", "127.0.0.1", "0.0.0.0")
}

func TestWebHostSettingsSaveFailureStillShowsStartupClass(t *testing.T) {
	srv := newWebHostSettingsFixture(t, "::1", "192.0.2.10")
	original, captured := srv.cfgPath, srv.address
	before, err := os.ReadFile(original)
	if err != nil {
		t.Fatal(err)
	}
	srv.cfgPath = filepath.Join(original, "config.yaml")
	form := url.Values{"revision": {"4"}, "log_level": {"warn"}}
	r := httptest.NewRequest(http.MethodPost, "/settings", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, r)
	if w.Code == http.StatusSeeOther || !strings.Contains(w.Body.String(), "設定の保存に失敗しました") {
		t.Fatalf("settings error response not shown, code %d", w.Code)
	}
	assertWebHostReadOnly(t, w.Body.String(), "特定IP指定（IPv4）", "ループバックIP指定（IPv6）", "ホスト設定の反映には再起動が必要", "192.0.2.10", "::1")
	after, err := os.ReadFile(original)
	if err != nil {
		t.Fatal(err)
	}
	if string(before) != string(after) || srv.cfg.Web.Host != "192.0.2.10" || srv.address != captured || srv.cfg.ConfigRevision != 4 || srv.cfg.LogLevel != "info" || srv.server != nil {
		t.Error("failed settings save changed configuration or started listener")
	}
}
