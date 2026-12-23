package web

import (
	"net/http"
	"strings"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/store"
)

// Snapshot targets before taking any database locks. The same request can
// read a detail, a related page and a queue under a single monitoring policy.
func (s *Server) withFindingScope(r *http.Request) *http.Request {
	path := r.URL.Path
	editor := strings.HasPrefix(path, "/settings/finding-context/")
	if r.Method != http.MethodGet && r.Method != http.MethodHead && (!editor || r.Method != http.MethodPost) {
		return r
	}
	if !editor && path != "/integrations" && path != "/api/v1/connectors/status" && path != "/api/v2/connectors/status" && path != "/security" && path != "/security/trends" && path != "/assets" && !strings.HasPrefix(path, "/assets/") &&
		path != "/findings" && !strings.HasPrefix(path, "/findings/") &&
		path != "/api/v1/assets" && path != "/api/v1/findings" && !strings.HasPrefix(path, "/api/v1/findings/") {
		return r
	}
	if !s.cfgMu.TryRLock() {
		deadline := time.NewTimer(500 * time.Millisecond)
		defer deadline.Stop()
		retry := time.NewTicker(10 * time.Millisecond)
		defer retry.Stop()
		for {
			select {
			case <-r.Context().Done():
				return nil
			case <-deadline.C:
				return nil
			case <-retry.C:
				if s.cfgMu.TryRLock() {
					goto locked
				}
			}
		}
	}
locked:
	defer s.cfgMu.RUnlock()
	return r.WithContext(store.WithFindingTargets(r.Context(), s.cfg.Targets))
}
