package web

import (
	"net/http"

	"github.com/g-kari/dependabot-alert-notice/internal/updater"
)

// SetUpdateMonitor connects the read-only view before the HTTP server starts.
func (s *Server) SetUpdateMonitor(m *updater.Monitor) { s.updates = m }

func (s *Server) handleUpdates(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	if !localAISettingsRequest(r) {
		http.Error(w, "更新状況は本体が動く端末の localhost で確認してください。", http.StatusForbidden)
		return
	}
	state := updater.Status{Current: "不明", Phase: "更新状況を取得できません"}
	if s.updates != nil {
		state = s.updates.Snapshot()
	}
	s.render(w, r, "updates.html", state)
}
