package web

import (
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/config"
)

func (s *Server) handleBusinessCalendarSettings(w http.ResponseWriter, r *http.Request) {
	// The settings middleware validates the existing CSRF cookie. Require the
	// form's token and revision in the body, not the query string.
	if r.URL.RawQuery != "" {
		http.Error(w, "設定はフォーム本文で指定してください", http.StatusBadRequest)
		return
	}
	if len(r.PostForm["csrf_token"]) != 1 {
		http.Error(w, "CSRF tokenが不正です", http.StatusForbidden)
		return
	}
	revisions := r.PostForm["revision"]
	if len(revisions) != 1 {
		http.Error(w, "revisionが不正です", http.StatusBadRequest)
		return
	}
	expected, err := strconv.ParseUint(revisions[0], 10, 64)
	if err != nil {
		http.Error(w, "revisionが不正です", http.StatusBadRequest)
		return
	}

	zones, hasZone := r.PostForm["timezone"]
	dates, hasDates := r.PostForm["holidays"]
	if (!hasZone && !hasDates) || (hasZone && len(zones) != 1) || (hasDates && len(dates) != 1) {
		http.Error(w, "営業日カレンダーの設定が不正です", http.StatusBadRequest)
		return
	}
	var zone string
	if hasZone {
		zone = strings.TrimSpace(zones[0])
		if zone != "" {
			// Local depends on the host; the calendar expects an explicit
			// timezone. LoadLocation also rejects traversal and absolute paths.
			if zone == "Local" {
				http.Error(w, "タイムゾーンはIANA名で指定してください", http.StatusBadRequest)
				return
			}
			if _, err := time.LoadLocation(zone); err != nil {
				http.Error(w, "タイムゾーンはIANA名で指定してください", http.StatusBadRequest)
				return
			}
		}
	}
	var holidays []string
	if hasDates {
		seen := make(map[string]bool)
		for _, line := range strings.Split(dates[0], "\n") {
			date := strings.TrimSpace(line)
			if date == "" {
				continue
			}
			parsed, err := time.Parse("2006-01-02", date)
			if err != nil || parsed.Year() < 1 || parsed.Format("2006-01-02") != date {
				http.Error(w, "休日はYYYY-MM-DD形式で1行に1日指定してください", http.StatusBadRequest)
				return
			}
			if !seen[date] {
				holidays = append(holidays, date)
				seen[date] = true
			}
		}
	}

	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	if expected != s.cfg.ConfigRevision {
		http.Error(w, "設定が更新されています。再読み込みしてから保存してください", http.StatusConflict)
		return
	}
	next, err := config.Clone(*s.cfg)
	if err != nil {
		http.Error(w, "設定の複製に失敗しました", http.StatusInternalServerError)
		return
	}
	if hasZone {
		next.BusinessCalendar.Timezone = zone
	}
	if hasDates {
		next.BusinessCalendar.Holidays = holidays
	}
	if err := next.Validate(); err != nil {
		http.Error(w, "設定が不正です: "+err.Error(), http.StatusBadRequest)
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
	http.Redirect(w, r, "/settings?saved=1#business-calendar", http.StatusSeeOther)
}
