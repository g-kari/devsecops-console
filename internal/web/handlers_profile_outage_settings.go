package web

import (
	"fmt"
	"net/http"
	"strconv"

	"github.com/g-kari/dependabot-alert-notice/internal/config"
)

type profileOutageRow struct {
	Index         int
	ID            string
	Minutes       int
	Raw           string
	Effective     string
	Editable      bool
	Shared        bool
	HasParent     bool
	Legacy        bool
	InvalidConfig bool
}

// ProfileOutageRows describes only an existing profile's outage tolerance.
// A zero child value inherits; a zero root or negative value is not a known
// outage tolerance. Shared parents are deliberately not editable here.
func (d settingsData) ProfileOutageRows() []profileOutageRow {
	if d.Config == nil {
		return nil
	}
	cfg := d.Config
	validConfig := cfg.Validate() == nil
	shared := make(map[string]bool)
	for _, p := range cfg.ServiceProfiles {
		if p.Extends != "" {
			shared[p.Extends] = true
		}
	}
	rows := make([]profileOutageRow, 0, len(cfg.ServiceProfiles))
	for i, p := range cfg.ServiceProfiles {
		row := profileOutageRow{
			Index:         i,
			ID:            p.ID,
			Minutes:       p.MaxOutageMinutes,
			Effective:     "未確認",
			Shared:        shared[p.ID],
			HasParent:     p.Extends != "",
			Legacy:        p.MaxOutageMinutes < 0,
			InvalidConfig: !validConfig,
		}
		switch {
		case p.MaxOutageMinutes < 0:
			row.Raw = fmt.Sprintf("%d（旧設定値）", p.MaxOutageMinutes)
		case p.MaxOutageMinutes > 0:
			row.Raw = fmt.Sprintf("%d 分", p.MaxOutageMinutes)
		case row.HasParent:
			row.Raw = "0（継承）"
		default:
			row.Raw = "0（未指定）"
		}
		if validConfig {
			if resolved, err := cfg.ResolveProfile(p.ID); err == nil {
				if resolved.MaxOutageMinutes > 0 {
					row.Effective = fmt.Sprintf("%d 分", resolved.MaxOutageMinutes)
				}
				row.Editable = !row.Shared
			}
		}
		rows = append(rows, row)
	}
	return rows
}

// handleProfileOutageSettings edits a single numeric value on an existing
// leaf profile. It does not create a target or run a risk sweep.
func (s *Server) handleProfileOutageSettings(w http.ResponseWriter, r *http.Request) {
	if r.URL.RawQuery != "" || r.ParseForm() != nil {
		http.Error(w, "設定は本文で指定してください", http.StatusBadRequest)
		return
	}
	if len(r.PostForm["csrf_token"]) != 1 {
		http.Error(w, "CSRF tokenが不正です", http.StatusForbidden)
		return
	}
	if !validCSRF(w, r) {
		return
	}
	if len(r.PostForm) != 4 || len(r.PostForm["profile_id"]) != 1 || len(r.PostForm["max_outage_minutes"]) != 1 || len(r.PostForm["revision"]) != 1 {
		http.Error(w, "対象・許容停止時間・設定リビジョンを1件ずつ指定してください", http.StatusBadRequest)
		return
	}
	rawRevision := r.PostForm.Get("revision")
	revision, err := strconv.ParseUint(rawRevision, 10, 64)
	if err != nil || strconv.FormatUint(revision, 10) != rawRevision {
		http.Error(w, "設定リビジョンが不正です", http.StatusBadRequest)
		return
	}
	raw := r.PostForm.Get("max_outage_minutes")
	minutes, err := strconv.Atoi(raw)
	if err != nil || minutes < 0 || strconv.Itoa(minutes) != raw {
		http.Error(w, "許容停止時間は0以上の整数（分）で指定してください", http.StatusBadRequest)
		return
	}
	id := r.PostForm.Get("profile_id")
	if id == "" {
		http.Error(w, "既存のプロファイルを指定してください", http.StatusBadRequest)
		return
	}
	unlock, err := s.repositoryPolicy.LockUpdate(r.Context())
	if err != nil {
		http.Error(w, "設定変更の待機を中止しました", http.StatusRequestTimeout)
		return
	}
	defer unlock()
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	if revision != s.cfg.ConfigRevision || revision == ^uint64(0) {
		http.Error(w, "設定が更新されているか保存できません。再読み込みしてください", http.StatusConflict)
		return
	}
	next, err := config.Clone(*s.cfg)
	if err != nil {
		http.Error(w, "設定の複製に失敗しました", http.StatusInternalServerError)
		return
	}
	if err := next.Validate(); err != nil {
		http.Error(w, "既存の設定が不正です", http.StatusBadRequest)
		return
	}
	index := -1
	for i, p := range next.ServiceProfiles {
		if p.Extends == id {
			http.Error(w, "共有・継承元の設定はこの画面では変更できません", http.StatusConflict)
			return
		}
		if p.ID == id {
			index = i
		}
	}
	if index < 0 {
		http.Error(w, "既存のプロファイルが見つかりません", http.StatusBadRequest)
		return
	}
	next.ServiceProfiles[index].MaxOutageMinutes = minutes
	if err := next.Validate(); err != nil {
		http.Error(w, "設定が不正です", http.StatusBadRequest)
		return
	}
	next.ConfigRevision++
	if s.cfgPath != "" {
		if err := config.Save(s.cfgPath, &next); err != nil {
			http.Error(w, "設定保存失敗", http.StatusInternalServerError)
			return
		}
	}
	*s.cfg = next
	s.settingsAppliedLocked(r.Context())
	http.Redirect(w, r, "/settings#profile-outage-settings", http.StatusSeeOther)
}
