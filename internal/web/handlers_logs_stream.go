package web

import (
	"encoding/json"
	"fmt"
	"net/http"
	"sort"

	"github.com/g-kari/dependabot-alert-notice/internal/model"
)

type logEvent struct {
	Timestamp string `json:"ts"`
	Level     string `json:"level"`
	AlertID   int    `json:"alert_id,omitempty"`
	Message   string `json:"message"`
}

func toLogEvent(e model.LogEntry) logEvent {
	return logEvent{
		Timestamp: e.Timestamp.Format("01-02 15:04:05"),
		Level:     e.Level,
		AlertID:   e.AlertID,
		Message:   e.Message,
	}
}

func (s *Server) handleLogsStream(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")

	flusher, ok := w.(http.Flusher)

	sendEvent := func(e model.LogEntry) {
		b, _ := json.Marshal(toLogEvent(e))
		_, _ = fmt.Fprintf(w, "data: %s\n\n", b)
		if ok {
			flusher.Flush()
		}
	}

	// 履歴の取得前から購読し、通知は追記分を読むきっかけとしてのみ使う。
	// 履歴と通知が重なっても、通知がバッファに収まらなくても、送信位置は一つ。
	ch := s.store.SubscribeLogs()
	defer s.store.UnsubscribeLogs(ch)
	existing := s.store.ListLogs()
	offset := len(existing)
	sort.Slice(existing, func(i, j int) bool {
		return existing[i].Timestamp.Before(existing[j].Timestamp)
	})
	for _, e := range existing {
		sendEvent(e)
	}

	// 初期ログ送信完了マーカー（クライアントが既存/新着を区別するため）
	_, _ = fmt.Fprintf(w, "event: ready\ndata: {}\n\n")
	if ok {
		flusher.Flush()
	}

	for {
		select {
		case <-r.Context().Done():
			return
		case _, ok := <-ch:
			if !ok {
				return
			}
			for _, entry := range s.store.LogsFrom(offset) {
				if r.Context().Err() != nil {
					return
				}
				sendEvent(entry)
				offset++
			}
		}
	}
}
