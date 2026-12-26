package web

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/g-kari/dependabot-alert-notice/internal/config"
	"github.com/g-kari/dependabot-alert-notice/internal/model"
	"github.com/g-kari/dependabot-alert-notice/internal/webauth"
)

const profileOutageTestPath = "/settings/service-profiles/outage"

func newProfileOutageSettings(t *testing.T) (*Server, *http.Cookie, string) {
	t.Helper()
	srv, db, _ := newTestServer(t)
	t.Cleanup(func() { _ = db.Close() })
	srv.cfg = config.Defaults()
	srv.cfg.ConfigRevision = 4
	srv.cfg.ServiceProfiles = []model.ServiceProfile{
		{ID: "shared-base", MaxOutageMinutes: 60},
		{ID: "leaf-service", Extends: "shared-base", Owner: "example", Repo: "fixture", OwnerTeam: "synthetic-team", MaxOutageMinutes: 0},
		{ID: "standalone", MaxOutageMinutes: 45},
		{ID: "legacy", MaxOutageMinutes: -5},
		{ID: "no-value"},
	}
	srv.cfgPath = filepath.Join(t.TempDir(), "config.yaml")
	if err := config.Save(srv.cfgPath, srv.cfg); err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/settings", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("settings GET = %d", w.Code)
	}
	for _, cookie := range w.Result().Cookies() {
		if cookie.Name == "csrf_token" && cookie.Value != "" {
			return srv, cookie, w.Body.String()
		}
	}
	t.Fatal("missing settings CSRF cookie")
	return nil, nil, ""
}

func postProfileOutage(srv *Server, cookie *http.Cookie, path string, values url.Values) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(values.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if cookie != nil {
		r.AddCookie(cookie)
	}
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, r)
	return w
}

func profileOutageForm(cookie *http.Cookie, id, minutes string) url.Values {
	return url.Values{"csrf_token": {cookie.Value}, "revision": {"4"}, "profile_id": {id}, "max_outage_minutes": {minutes}}
}

func TestProfileOutageSettingsFormShowsRawEffectiveAndLeafOnly(t *testing.T) {
	srv, cookie, page := newProfileOutageSettings(t)
	for _, needle := range []string{
		`href="#profile-outage-settings"`,
		`id="profile-outage-settings"`,
		`action="/settings/service-profiles/outage"`,
		`name="profile_id" value="leaf-service"`,
		`name="revision" value="4"`,
		`name="csrf_token" value="` + cookie.Value + `"`,
		`id="outage-raw-1">0（継承）`,
		`id="outage-effective-1">60 分`,
		`id="outage-effective-2">45 分`,
		`id="outage-raw-3">-5（旧設定値）`,
		`id="outage-effective-3">未確認`,
		`id="outage-raw-4">0（未指定）`,
		`id="outage-effective-4">未確認`,
		"共有・継承元の設定はこの画面では変更できません",
		"実際の停止時間を示すものではありません",
		"このプロファイルを参照する後続のリスク評価に使われます（複数の検出に影響する場合があります）。",
	} {
		if !strings.Contains(page, needle) {
			t.Errorf("outage settings missing %q", needle)
		}
	}
	_, section, found := strings.Cut(page, `id="profile-outage-settings"`)
	if !found {
		t.Fatal("outage section missing")
	}
	section, _, _ = strings.Cut(section, "</section>")
	for _, forbidden := range []string{`name="profile_id" value="shared-base"`, "synthetic-team", "example", "fixture", `name="owner"`, `name="repo"`, `name="extends"`} {
		if strings.Contains(section, forbidden) {
			t.Errorf("outage section exposes unrelated fields or parent edit %q", forbidden)
		}
	}
	if srv.cfg.ConfigRevision != 4 || srv.cfg.ServiceProfiles[1].MaxOutageMinutes != 0 || len(srv.riskConfigChanged) != 0 {
		t.Error("GET changed configuration")
	}
}

func TestProfileOutageSettingsSavesOnlySelectedLeafAndResolvesInheritance(t *testing.T) {
	for _, tc := range []struct {
		name, id, input string
		index, raw      int
		effective       int
	}{
		{"override", "leaf-service", "90", 1, 90, 90},
		{"inherit", "leaf-service", "0", 1, 0, 60},
		{"clear_standalone", "standalone", "0", 2, 0, 0},
		{"correct_legacy", "legacy", "15", 3, 15, 15},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, cookie, _ := newProfileOutageSettings(t)
			if tc.name == "inherit" {
				srv.cfg.ServiceProfiles[1].MaxOutageMinutes = 120
				if err := config.Save(srv.cfgPath, srv.cfg); err != nil {
					t.Fatal(err)
				}
			}
			want, err := config.Clone(*srv.cfg)
			if err != nil {
				t.Fatal(err)
			}
			want.ServiceProfiles[tc.index].MaxOutageMinutes = tc.raw
			want.ConfigRevision++
			w := postProfileOutage(srv, cookie, profileOutageTestPath, profileOutageForm(cookie, tc.id, tc.input))
			if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/settings#profile-outage-settings" {
				t.Fatalf("outage save = %d redirect %q", w.Code, w.Header().Get("Location"))
			}
			snap, err := srv.ConfigurationSnapshot()
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(snap.Config, want) {
				t.Error("outage save changed fields outside the selected tolerance and revision")
			}
			saved, err := config.Load(srv.cfgPath)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(saved.ServiceProfiles, want.ServiceProfiles) || saved.ConfigRevision != 5 {
				t.Error("outage save did not persist exact profiles and revision")
			}
			effective, err := snap.Config.ResolveProfile(tc.id)
			if err != nil || effective.MaxOutageMinutes != tc.effective {
				t.Errorf("effective outage = %d, err %v", effective.MaxOutageMinutes, err)
			}
			if len(srv.riskConfigChanged) != 1 || len(srv.feedConfigChanged) != 0 || srv.server != nil {
				t.Error("outage save did not signal only the existing local settings refresh")
			}
			w = httptest.NewRecorder()
			r := httptest.NewRequest(http.MethodGet, "/settings", nil)
			r.AddCookie(cookie)
			srv.Handler().ServeHTTP(w, r)
			if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `name="revision" value="5"`) {
				t.Error("saved profile form did not reopen with updated revision")
			}
		})
	}
}

func TestProfileOutageSettingsRejectsInputsAtomically(t *testing.T) {
	for _, tc := range []struct {
		name, path string
		change     func(url.Values)
		status     int
	}{
		{"missing", profileOutageTestPath, func(v url.Values) { v.Del("max_outage_minutes") }, http.StatusBadRequest},
		{"negative", profileOutageTestPath, func(v url.Values) { v.Set("max_outage_minutes", "-1") }, http.StatusBadRequest},
		{"noninteger", profileOutageTestPath, func(v url.Values) { v.Set("max_outage_minutes", "1.5") }, http.StatusBadRequest},
		{"overflow", profileOutageTestPath, func(v url.Values) { v.Set("max_outage_minutes", "999999999999999999999") }, http.StatusBadRequest},
		{"leading_sign", profileOutageTestPath, func(v url.Values) { v.Set("max_outage_minutes", "+5") }, http.StatusBadRequest},
		{"duplicate_minutes", profileOutageTestPath, func(v url.Values) { v.Add("max_outage_minutes", "90") }, http.StatusBadRequest},
		{"unknown", profileOutageTestPath, func(v url.Values) { v.Set("profile_id", "unknown") }, http.StatusBadRequest},
		{"parent", profileOutageTestPath, func(v url.Values) { v.Set("profile_id", "shared-base") }, http.StatusConflict},
		{"duplicate_id", profileOutageTestPath, func(v url.Values) { v.Add("profile_id", "standalone") }, http.StatusBadRequest},
		{"stale", profileOutageTestPath, func(v url.Values) { v.Set("revision", "3") }, http.StatusConflict},
		{"duplicate_revision", profileOutageTestPath, func(v url.Values) { v.Add("revision", "4") }, http.StatusBadRequest},
		{"wrong_token", profileOutageTestPath, func(v url.Values) { v.Set("csrf_token", "wrong") }, http.StatusForbidden},
		{"duplicate_token", profileOutageTestPath, func(v url.Values) { v.Add("csrf_token", v.Get("csrf_token")) }, http.StatusForbidden},
		{"query", profileOutageTestPath + "?profile_id=standalone", nil, http.StatusBadRequest},
		{"unrelated_field", profileOutageTestPath, func(v url.Values) { v.Set("repo", "another") }, http.StatusBadRequest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, cookie, _ := newProfileOutageSettings(t)
			before, err := os.ReadFile(srv.cfgPath)
			if err != nil {
				t.Fatal(err)
			}
			want, err := config.Clone(*srv.cfg)
			if err != nil {
				t.Fatal(err)
			}
			form := profileOutageForm(cookie, "leaf-service", "90")
			if tc.change != nil {
				tc.change(form)
			}
			w := postProfileOutage(srv, cookie, tc.path, form)
			if w.Code != tc.status {
				t.Errorf("rejected outage POST = %d, want %d", w.Code, tc.status)
			}
			after, err := os.ReadFile(srv.cfgPath)
			if err != nil {
				t.Fatal(err)
			}
			snap, err := srv.ConfigurationSnapshot()
			if err != nil {
				t.Fatal(err)
			}
			if string(before) != string(after) || !reflect.DeepEqual(snap.Config, want) || len(srv.riskConfigChanged) != 0 {
				t.Error("rejected outage setting mutated configuration or signalled refresh")
			}
		})
	}
}

func TestProfileOutageSettingsFailedSaveAndAccessBoundaries(t *testing.T) {
	srv, cookie, _ := newProfileOutageSettings(t)
	original := srv.cfgPath
	before, err := os.ReadFile(original)
	if err != nil {
		t.Fatal(err)
	}
	srv.cfgPath = filepath.Join(original, "config.yaml")
	form := profileOutageForm(cookie, "leaf-service", "90")
	w := postProfileOutage(srv, cookie, profileOutageTestPath, form)
	if w.Code != http.StatusInternalServerError {
		t.Errorf("save failure = %d", w.Code)
	}
	srv.cfgPath = original
	w = postProfileOutage(srv, nil, profileOutageTestPath, form)
	if w.Code != http.StatusForbidden {
		t.Errorf("cookie missing = %d", w.Code)
	}
	r := httptest.NewRequest(http.MethodPost, profileOutageTestPath, strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Origin", "https://other.invalid")
	r.Header.Set("Sec-Fetch-Site", "cross-site")
	r.AddCookie(cookie)
	w = httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, r)
	if w.Code != http.StatusForbidden {
		t.Errorf("cross-origin save = %d", w.Code)
	}
	f := newAccessFixture(t, "console", webauth.Admin)
	serveAccess(t, srv.protectedHandler(srv.routes(), f.gate), f.request(http.MethodGet, "/settings", nil), http.StatusForbidden)
	r = f.request(http.MethodPost, profileOutageTestPath, url.Values{"csrf_token": {f.session.token()}, "revision": {"4"}, "profile_id": {"leaf-service"}, "max_outage_minutes": {"90"}})
	serveAccess(t, srv.protectedHandler(srv.routes(), f.gate), r, http.StatusForbidden)
	after, err := os.ReadFile(original)
	if err != nil {
		t.Fatal(err)
	}
	if string(before) != string(after) || srv.cfg.ConfigRevision != 4 || srv.cfg.ServiceProfiles[1].MaxOutageMinutes != 0 || len(srv.riskConfigChanged) != 0 {
		t.Error("failed or denied request changed profile setting or signalled refresh")
	}
}
