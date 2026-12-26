package web

import (
	"context"
	"errors"
	"net"
	"net/http"
	"slices"
	"strings"

	"github.com/g-kari/dependabot-alert-notice/internal/summary"
)

const lastAIProfile = "console_last_ai_profile"

type aiSettingsPage struct {
	CSRF               string
	Profiles           []summary.Profile
	Last               string
	Checked            summary.Profile
	Failed             bool
	Models             []string
	ModelCount         int
	Saved              summary.SavedInfo
	Notice, Problem    string
	ManagedIDs         []string
	ManagedSelected    string
	ManagedInfo        summary.ManagedInfo
	ManagedReady       bool
	ManagedCheckFailed bool
	ManagedModels      []string
	ManagedModelCount  int
}

type aiManagedCard struct{ ID, Name string }

func (d aiSettingsPage) ManagedCards() []aiManagedCard {
	cards := make([]aiManagedCard, 0, len(d.ManagedIDs))
	for _, id := range d.ManagedIDs {
		cards = append(cards, aiManagedCard{ID: id, Name: "端末管理 " + strings.TrimPrefix(id, "managed-")})
	}
	return cards
}

func (d aiSettingsPage) ManagedName() string {
	return "端末管理 " + strings.TrimPrefix(d.ManagedSelected, "managed-")
}

// ProviderGroups separates app/locally provided connections from externally
// provisioned environment settings. It only groups existing display metadata.
func (d aiSettingsPage) ProviderGroups() []aiProviderGroup {
	groups := []aiProviderGroup{
		{HeadingID: "local-provider-heading", Local: true},
		{HeadingID: "external-provider-heading"},
	}
	for _, profile := range d.Profiles {
		index := 0
		if profile.BaseVariable != "" {
			index = 1
		}
		groups[index].Profiles = append(groups[index].Profiles, profile)
	}
	return groups
}

type aiProviderGroup struct {
	HeadingID string
	Local     bool
	Profiles  []summary.Profile
}

func (s *Server) registerAISettings(mux *http.ServeMux) {
	handler := s.aiSettingsHandler(summary.Profiles, summary.ListModels)
	mux.Handle("GET /settings/ai", handler)
	mux.Handle("POST /settings/ai", handler)
}

// Only direct requests to the local console can list or check profiles.
// In particular, a loopback peer alone can be a tunnel or a reverse proxy.
func localAISettingsRequest(r *http.Request) bool {
	remote, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil || !net.ParseIP(remote).IsLoopback() {
		return false
	}
	host, _, err := net.SplitHostPort(r.Host)
	if err != nil {
		host = r.Host
	}
	if !loopbackHost(host) {
		return false
	}
	for key := range r.Header {
		name := strings.ToLower(key)
		if name == "forwarded" || strings.HasPrefix(name, "x-forwarded-") || name == "x-real-ip" ||
			name == "cf-connecting-ip" || name == "true-client-ip" {
			return false
		}
	}
	return true
}

func (s *Server) aiSettingsHandler(profiles func() []summary.Profile, list func(context.Context, string) ([]string, error)) http.Handler {
	return s.aiHandlerWithManaged(profiles, list, summary.SystemVault(), summary.SystemManagedVault())
}

type aiVault interface {
	Save(string, string, string) error
	Delete() error
	Inspect(context.Context, bool) (summary.SavedInfo, []string, error)
}

func (s *Server) aiHandler(profiles func() []summary.Profile, list func(context.Context, string) ([]string, error), vault aiVault) http.Handler {
	return s.aiHandlerWithManaged(profiles, list, vault, nil)
}

type managedAIVault interface {
	Show(string) (summary.ManagedInfo, error)
	Save(string, string, string, string, string) (summary.ManagedInfo, error)
	Check(context.Context, string, string) (summary.ManagedInfo, []string, error)
	Delete(string, string) error
}

func newAISettingsPage(r *http.Request, w http.ResponseWriter, profiles func() []summary.Profile, managed managedAIVault) aiSettingsPage {
	data := aiSettingsPage{CSRF: issueCSRF(w, r), Profiles: profiles()}
	if managed != nil {
		data.ManagedIDs = summary.ManagedProfileIDs()
	}
	return data
}

func (s *Server) aiHandlerWithManaged(profiles func() []summary.Profile, list func(context.Context, string) ([]string, error), vault aiVault, managed managedAIVault) http.Handler {
	return http.NewCrossOriginProtection().Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		if !localAISettingsRequest(r) {
			http.Error(w, "AI 接続先は本体が動作している端末の localhost から開いてください", http.StatusForbidden)
			return
		}
		if r.URL.RawQuery != "" || r.URL.ForceQuery {
			http.Error(w, "クエリは指定できません", http.StatusBadRequest)
			return
		}
		if r.Method == http.MethodPost {
			r.Body = http.MaxBytesReader(w, r.Body, 8192)
			if !validCSRF(w, r) {
				return
			}
			if r.PostForm.Has("action") {
				data := newAISettingsPage(r, w, profiles, managed)
				var valid bool
				if strings.HasPrefix(r.PostForm.Get("action"), "managed-") {
					valid = managed != nil && data.managedAction(r, managed)
				} else {
					valid = data.savedAction(r, vault)
				}
				if !valid {
					http.Error(w, "操作と入力項目を確認してください", http.StatusBadRequest)
					return
				}
				s.render(w, r, "ai_settings.html", data)
				return
			}
			if len(r.PostForm) != 2 || len(r.PostForm["csrf_token"]) != 1 || len(r.PostForm["profile"]) != 1 {
				http.Error(w, "確認する接続先を1つ選んでください", http.StatusBadRequest)
				return
			}
		}

		data := newAISettingsPage(r, w, profiles, managed)
		last, cookieErr := r.Cookie(lastAIProfile)
		for _, p := range data.Profiles {
			if !p.Configured {
				continue
			}
			if cookieErr == nil && last.Value == p.ID {
				data.Last = p.ID
			}
			if r.Method == http.MethodPost && r.PostForm.Get("profile") == p.ID {
				data.Checked = p
			}
		}
		if r.Method == http.MethodPost {
			if data.Checked.ID == "" {
				http.Error(w, "設定済みの接続先を選んでください", http.StatusBadRequest)
				return
			}
			models, err := list(r.Context(), data.Checked.ID)
			if err != nil || len(models) == 0 {
				data.Failed = true
			} else {
				data.ModelCount = len(models)
				data.Models = models[:min(100, len(models))]
				data.Last = data.Checked.ID
				http.SetCookie(w, &http.Cookie{
					Name: lastAIProfile, Value: data.Last, Path: "/settings/ai",
					HttpOnly: true, SameSite: http.SameSiteStrictMode, Secure: r.TLS != nil,
				})
			}
		}
		s.render(w, r, "ai_settings.html", data)
	}))
}

func (d *aiSettingsPage) savedAction(r *http.Request, v aiVault) bool {
	form := r.PostForm
	action := form.Get("action")
	fields := []string{"action", "csrf_token"}
	if action == "save" {
		fields = append(fields, "base", "model", "key")
	}
	if len(form) != len(fields) {
		return false
	}
	for _, field := range fields {
		if len(form[field]) != 1 {
			return false
		}
	}
	switch action {
	case "save":
		if err := v.Save(form.Get("base"), form.Get("model"), form.Get("key")); err != nil {
			d.Problem = "保存できませんでした。URL・モデル・キーと OS の資格情報ストアを確認してください。"
		} else {
			d.Notice = "この端末に保存しました。接続テストはまだ実行していません。"
		}
	case "delete":
		if err := v.Delete(); err != nil {
			d.Problem = "削除できませんでした。OS の資格情報ストアを確認してください。"
		} else {
			d.Notice = "アプリの接続設定を削除しました。"
		}
	case "show", "test":
		info, models, err := v.Inspect(r.Context(), action == "test")
		d.Saved = info
		switch {
		case info.Base == "":
			d.Problem = "保存した設定がないか、OS の資格情報ストアを開けません。"
		case err != nil:
			d.Problem = "モデル一覧を取得できませんでした。URL・認証・アクセス権を確認してください。"
		case action == "show":
			d.Notice = "保存した URL とモデルを読み込みました。キーは表示しません。"
		default:
			d.Checked = summary.Profile{ID: "saved", Name: "この端末の接続先"}
			d.ModelCount = len(models)
			d.Models = models[:min(len(models), 100)]
			if slices.Contains(models, info.Model) {
				d.Notice = "接続できました。保存したモデルを一覧で確認しました。"
			} else {
				d.Problem = "接続できましたが、保存したモデルは一覧にありません。"
			}
		}
	default:
		return false
	}
	return true
}

// managedAction handles explicit user operations for a single fixed slot.
// No request may select a URL or key for a model-list test.
func (d *aiSettingsPage) managedAction(r *http.Request, v managedAIVault) bool {
	form := r.PostForm
	action := form.Get("action")
	fields := []string{"action", "csrf_token", "slot"}
	switch action {
	case "managed-show":
	case "managed-save":
		fields = append(fields, "revision", "base", "model", "key")
	case "managed-test", "managed-delete":
		fields = append(fields, "revision")
	default:
		return false
	}
	if len(form) != len(fields) {
		return false
	}
	for _, field := range fields {
		if len(form[field]) != 1 {
			return false
		}
	}
	id := form.Get("slot")
	if !slices.Contains(summary.ManagedProfileIDs(), id) {
		return false
	}
	d.ManagedSelected = id
	switch action {
	case "managed-show":
		info, err := v.Show(id)
		switch {
		case errors.Is(err, summary.ErrManagedMissing):
			d.ManagedReady = true
			d.Notice = "この接続先は未設定です。接続情報を入力して保存してください。"
		case err != nil:
			d.Problem = "保存情報を読み込めませんでした。OS の資格情報ストアを確認してください。"
		default:
			d.ManagedReady = true
			d.ManagedInfo = info
			d.Notice = "保存した URL とモデルを読み込みました。キーは表示しません。"
		}
	case "managed-save":
		info, err := v.Save(id, form.Get("revision"), form.Get("base"), form.Get("model"), form.Get("key"))
		switch {
		case errors.Is(err, summary.ErrManagedChanged):
			d.Problem = "接続設定が変更されました。設定を開き直してください。"
		case err != nil:
			d.Problem = "保存できませんでした。設定を開き直してから再入力してください。"
		default:
			d.ManagedReady = true
			d.ManagedInfo = info
			d.Notice = "この接続先に保存しました。モデル一覧は未確認です。"
		}
	case "managed-delete":
		revision := form.Get("revision")
		if revision == "" {
			return false
		}
		err := v.Delete(id, revision)
		switch {
		case errors.Is(err, summary.ErrManagedChanged) || errors.Is(err, summary.ErrManagedMissing):
			d.Problem = "接続設定が変更されました。設定を開き直してください。"
		case err != nil:
			d.Problem = "削除できませんでした。保存情報を開き直してください。"
		default:
			d.ManagedReady = true
			d.Notice = "この接続先の設定だけを削除しました。"
		}
	case "managed-test":
		revision := form.Get("revision")
		if revision == "" {
			return false
		}
		info, models, err := v.Check(r.Context(), id, revision)
		switch {
		case errors.Is(err, summary.ErrManagedChanged) || errors.Is(err, summary.ErrManagedMissing):
			d.Problem = "接続設定が変更されました。設定を開き直してください。"
		case err != nil || len(models) == 0:
			if info.Revision == revision {
				d.ManagedReady = true
				d.ManagedInfo = info
				d.ManagedCheckFailed = true
				d.Problem = "モデル一覧を取得できませんでした。保存設定は維持しています。"
			} else {
				d.Problem = "モデル一覧を取得できませんでした。設定を開き直して再確認してください。"
			}
		case info.Revision != revision:
			d.Problem = "接続設定が変更されました。設定を開き直してください。"
		default:
			d.ManagedReady = true
			d.ManagedInfo = info
			d.ManagedModelCount = len(models)
			d.ManagedModels = models[:min(100, len(models))]
			d.Notice = "保存版のモデル一覧を取得しました。生成可否は未確認です。"
			if !slices.Contains(models, info.Model) {
				d.Problem = "保存したモデル ID は一覧にありません。設定内容を確認してください。"
			}
		}
	}
	return true
}
