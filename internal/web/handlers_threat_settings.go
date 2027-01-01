package web

import (
	"net/http"
	"strconv"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/config"
)

// handleThreatTimeout saves only the waiting time used by the existing
// passive feed collectors. It never starts a collector or changes its scope.
func (s *Server) handleThreatTimeout(w http.ResponseWriter, r *http.Request) {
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
	if len(r.PostForm) != 3 || len(r.PostForm["timeout"]) != 1 || len(r.PostForm["revision"]) != 1 {
		http.Error(w, "タイムアウトと設定リビジョンを1件指定してください", http.StatusBadRequest)
		return
	}
	rawRevision := r.PostForm.Get("revision")
	revision, err := strconv.ParseUint(rawRevision, 10, 64)
	if err != nil || strconv.FormatUint(revision, 10) != rawRevision {
		http.Error(w, "設定リビジョンが不正です", http.StatusBadRequest)
		return
	}
	timeout, err := time.ParseDuration(r.PostForm.Get("timeout"))
	if err != nil || timeout <= 0 {
		http.Error(w, "取得タイムアウトは正の時間で指定してください（例: 10s、1m）", http.StatusBadRequest)
		return
	}
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	if revision != s.cfg.ConfigRevision {
		http.Error(w, "設定が更新されています。再読み込みしてから保存してください", http.StatusConflict)
		return
	}
	next, err := config.Clone(*s.cfg)
	if err != nil {
		http.Error(w, "設定の複製に失敗しました", http.StatusInternalServerError)
		return
	}
	next.Threat.Timeout = timeout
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
	http.Redirect(w, r, "/settings#threat-timeout-settings", http.StatusSeeOther)
}
