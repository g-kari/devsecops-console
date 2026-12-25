package web

import (
	"context"
	"net/http"
	"slices"
	"strconv"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/store"
)

type todayView struct {
	Title, Filter, Previous, Next string
	Owner                         int
	OwnerUnavailable              bool
	At                            time.Time
	Page                          store.TodayPage
}

func (s *Server) handleToday(w http.ResponseWriter, r *http.Request) {
	v, err := parseFindingsAPIValues(r.URL.RawQuery, "today", "owner", "due", "offset")
	filter := v.Get("due")
	if err != nil || v.Get("today") != "1" || (filter != "" && filter != "overdue" && filter != "review") {
		s.nativeConsoleError(w, r, http.StatusBadRequest)
		return
	}
	owner := -1
	if v.Get("owner") != "" {
		n, e := strconv.ParseUint(v.Get("owner"), 10, 31)
		if e != nil {
			s.nativeConsoleError(w, r, http.StatusBadRequest)
			return
		}
		owner = int(n)
	}
	_, offset, err := findingsAPIPagination(v)
	if err != nil {
		s.nativeConsoleError(w, r, http.StatusBadRequest)
		return
	}
	const limit = 30
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	data := todayView{Title: "今日の対応", Owner: owner, Filter: filter, At: s.consoleTime()}
	data.Page, err = s.store.QueryToday(ctx, data.At, owner, filter, limit, offset)
	if err != nil {
		s.overviewUnavailable(w, r, "今日の対応を集計できません", "対応一覧で確認してください。対象が5万件を超える場合は集計を中断します。")
		return
	}
	data.OwnerUnavailable = owner > 0 && !slices.Contains(data.Page.Owners, owner)
	data.Previous, data.Next = nativeFindingPagination("/security", v, data.Page.Total, limit, offset)
	s.renderNativeFindings(w, r, http.StatusOK, "today.html", data)
}
