package web

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestAppearanceFollowsEachBrowserAcrossConsolePages(t *testing.T) {
	srv, _ := newFindingsAPITestServer(t)
	app := srv.Handler()
	for _, mode := range []string{"auto", "dark", "light", "unsupported"} {
		want := mode
		if mode == "unsupported" {
			want = "auto"
		}
		for _, path := range []string{"/settings", "/findings", "/assets", "/security", "/logs"} {
			r := httptest.NewRequest(http.MethodGet, path, nil)
			if mode != "auto" {
				r.AddCookie(&http.Cookie{Name: "console_theme", Value: mode})
			}
			w := httptest.NewRecorder()
			app.ServeHTTP(w, r)
			body := w.Body.String()
			if w.Code != http.StatusOK || !strings.Contains(body, `data-theme="`+want+`"`) {
				t.Errorf("GET %s with %s: got %d, expected %q appearance", path, mode, w.Code, want)
			}
			if path == "/settings" && (!strings.Contains(body, `action="/settings/appearance"`) || !strings.Contains(body, `value="`+want+`" selected`)) {
				t.Errorf("settings did not select %s", want)
			}
		}
	}
}

func TestAppearanceChangesOnlyBrowserPreference(t *testing.T) {
	srv, _ := newFindingsAPITestServer(t)
	app := srv.Handler()
	for _, tc := range []struct {
		mode, token string
		want        int
	}{
		{"light", "match", 303}, {"dark", "match", 303}, {"auto", "match", 303}, {"other", "match", 400}, {"dark", "", 403},
	} {
		data := url.Values{"theme": {tc.mode}, "csrf_token": {tc.token}}
		r := httptest.NewRequest(http.MethodPost, "/settings/appearance", strings.NewReader(data.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.AddCookie(&http.Cookie{Name: "csrf_token", Value: "match"})
		w := httptest.NewRecorder()
		app.ServeHTTP(w, r)
		if w.Code != tc.want {
			t.Errorf("mode %q: got %d, want %d", tc.mode, w.Code, tc.want)
			continue
		}
		res := w.Result()
		cookies := res.Cookies()
		if err := res.Body.Close(); err != nil {
			t.Fatal(err)
		}
		if tc.want == 303 {
			if len(cookies) != 1 || cookies[0].Name != "console_theme" || cookies[0].Path != "/" || !cookies[0].HttpOnly || cookies[0].SameSite != http.SameSiteStrictMode || w.Header().Get("Location") != "/settings#appearance" {
				t.Fatalf("mode %s: unexpected preference response", tc.mode)
			}
			if (tc.mode == "auto" && cookies[0].MaxAge >= 0) || (tc.mode != "auto" && (cookies[0].Value != tc.mode || cookies[0].MaxAge <= 0)) {
				t.Errorf("mode %s: wrong preference lifetime or value", tc.mode)
			}
		} else if len(cookies) != 0 {
			t.Error("invalid form changed a preference")
		}
	}
}
