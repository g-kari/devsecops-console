package web

import (
	"html/template"
	"net/http"
)

const themeCookie = "console_theme"

var displayOptions = []struct{ key, standard, alternative string }{
	{"size", "standard", "large"},
	{"density", "regular", "compact"},
	{"detail", "full", "simple"},
}

// Keep display preferences per browser, independent of the shared monitoring config.
func pageTemplateFuncs(page string, r *http.Request) template.FuncMap {
	funcs := consoleTemplateFuncs(page)
	mode := "auto"
	if c, err := r.Cookie(themeCookie); err == nil && (c.Value == "light" || c.Value == "dark") {
		mode = c.Value
	}
	funcs["consoleTheme"] = func() string { return mode }
	for _, opt := range displayOptions {
		value := opt.standard
		if c, err := r.Cookie("console_" + opt.key); err == nil && c.Value == opt.alternative {
			value = c.Value
		}
		funcs["display"+opt.key] = func() string { return value }
	}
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
	prefs := []*http.Cookie{pref}
	for _, opt := range displayOptions {
		values, exists := r.PostForm[opt.key]
		if !exists {
			continue
		}
		if len(values) != 1 || (values[0] != opt.standard && values[0] != opt.alternative) {
			http.Error(w, "表示設定が不正です", http.StatusBadRequest)
			return
		}
		c := *pref
		c.Name = "console_" + opt.key
		c.Value = values[0]
		c.MaxAge = 365 * 24 * 60 * 60
		if c.Value == opt.standard {
			c.MaxAge = -1
		}
		prefs = append(prefs, &c)
	}
	if auth, ok := r.Context().Value(webRequestKey{}).(webRequest); ok {
		if err := auth.recordLocalChange(r, "cookie_prepared", themeCookie, 0, 0); err != nil {
			webChangeError(w, err)
			return
		}
	}
	for _, c := range prefs {
		http.SetCookie(w, c)
	}
	if r.Header.Get("X-Display-Save") == "1" {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Display-Token", issueCSRF(w, r))
		w.WriteHeader(http.StatusNoContent)
		return
	}
	http.Redirect(w, r, "/settings#appearance", http.StatusSeeOther)
}
