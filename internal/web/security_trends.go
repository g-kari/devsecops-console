package web

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/store"
)

type securityTrendsPage struct {
	Title, Start, End, Today, Source, Category, AssetID, Notice string
	Days                                                        []store.SecurityTrendDay
}

func (s *Server) handleSecurityTrends(w http.ResponseWriter, r *http.Request) {
	if !s.nativeFindingsGET(w, r) {
		return
	}
	v, err := parseFindingsAPIValues(r.URL.RawQuery, "start", "end", "source", "asset_id")
	if err != nil {
		s.nativeConsoleError(w, r, http.StatusBadRequest)
		return
	}
	today := s.consoleTime().Truncate(24 * time.Hour)
	q := store.TrendQuery{Source: "dependabot", AssetID: v.Get("asset_id"), End: today}
	if v.Has("source") {
		q.Source = v.Get("source")
	}
	if v.Has("end") {
		q.End, err = time.Parse(time.DateOnly, v.Get("end"))
		if err != nil || q.End.After(today) {
			s.nativeConsoleError(w, r, http.StatusBadRequest)
			return
		}
	}
	q.Start = q.End.AddDate(0, 0, -7)
	if v.Has("start") {
		q.Start, err = time.Parse(time.DateOnly, v.Get("start"))
	}
	if err != nil || !q.Valid() {
		s.nativeConsoleError(w, r, http.StatusBadRequest)
		return
	}
	data := securityTrendsPage{Title: "日別の傾向", Source: q.Source, Category: q.Category(), AssetID: q.AssetID,
		Start: q.Start.Format(time.DateOnly), End: q.End.Format(time.DateOnly), Today: today.Format(time.DateOnly)}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	started := time.Now()
	data.Days, err = s.store.QuerySecurityTrends(ctx, q)
	w.Header().Set("Server-Timing", fmt.Sprintf("trends;dur=%d", time.Since(started).Milliseconds()))
	status := http.StatusOK
	switch {
	case errors.Is(err, store.ErrTrendLimit):
		data.Notice = "集計上限を超えたため、件数は不明です。期間を短くして再試行してください。"
	case err != nil:
		slog.WarnContext(r.Context(), "Daily trend read failed", "error", err)
		status = http.StatusServiceUnavailable
		data.Notice = "履歴を集計できませんでした。時間をおいて再試行してください。"
		w.Header().Set("Retry-After", "5")
	}
	s.renderNativeFindings(w, r, status, "security_trends.html", data)
}
