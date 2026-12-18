package web

import (
	"html/template"
	"net/http"
)

const themeCookie = "console_theme"

// Keep display preferences per browser, independent of the shared monitoring config.
func pageTemplateFuncs(page string, r *http.Request) template.FuncMap {
	funcs := consoleTemplateFuncs(page)
	mode := "auto"
	if c, err := r.Cookie(themeCookie); err == nil && (c.Value == "light" || c.Value == "dark") {
		mode = c.Value
	}
	funcs["consoleTheme"] = func() string { return mode }
	return funcs
}

func handleAppearance(w http.ResponseWriter, r *http.Request) {
	if !validCSRF(w, r) {
		return
	}
	choice := r.PostForm["theme"]
	if len(choice) != 1 {
		http.Error(w, "表示モードを1つ選択してください", http.StatusBadRequest)
		return
	}
	pref := &http.Cookie{Name: themeCookie, Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode, Secure: r.TLS != nil}
	switch choice[0] {
	case "auto":
		pref.MaxAge = -1
	case "light", "dark":
		pref.Value = choice[0]
		pref.MaxAge = 365 * 24 * 60 * 60
	default:
		http.Error(w, "表示モードが不正です", http.StatusBadRequest)
		return
	}
	if auth, ok := r.Context().Value(webRequestKey{}).(webRequest); ok {
		if err := auth.recordLocalChange(r, "cookie_prepared", themeCookie, 0, 0); err != nil {
			webChangeError(w, err)
			return
		}
	}
	http.SetCookie(w, pref)
	http.Redirect(w, r, "/settings#appearance", http.StatusSeeOther)
}
