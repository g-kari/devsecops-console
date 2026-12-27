package web

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/model"
)

type replayRecorder struct {
	*httptest.ResponseRecorder
	onFlush func()
}

func (w *replayRecorder) Flush() {
	w.ResponseRecorder.Flush()
	w.onFlush()
}

func TestLogsStream_Handoff(t *testing.T) {
	srv, st, _ := newTestServer(t)
	t.Cleanup(func() { _ = st.Close() })
	st.AddLog(model.LogEntry{Message: "before-connect"})
	req := httptest.NewRequest(http.MethodGet, "/api/logs-stream", nil)
	ctx, cancel := withTimeout(req.Context(), 2*time.Second)
	defer cancel()
	w := &replayRecorder{ResponseRecorder: httptest.NewRecorder()}
	flushes := 0
	w.onFlush = func() {
		flushes++
		if flushes == 1 {
			st.AddLog(model.LogEntry{Message: "during-replay"})
			for i := 0; i < 64; i++ {
				st.AddLog(model.LogEntry{Message: "burst"})
			}
		}
		if flushes == 3 {
			st.AddLog(model.LogEntry{Message: "after-ready"})
		}
		if strings.Contains(w.Body.String(), "after-ready") {
			cancel()
		}
	}
	srv.handleLogsStream(w, req.WithContext(ctx))
	history, live, ok := strings.Cut(w.Body.String(), "event: ready")
	if !ok || strings.Count(history, "before-connect") != 1 || strings.Contains(history, "during-replay") ||
		strings.Count(live, "during-replay") != 1 || strings.Contains(live, "before-connect") ||
		strings.Count(live, "burst") != 64 || strings.Count(live, "after-ready") != 1 {
		t.Fatalf("unexpected handoff: %s", w.Body.String())
	}
}

func TestLogsStream_Headers(t *testing.T) {
	srv, _, _ := newTestServer(t)

	req := httptest.NewRequest(http.MethodGet, "/api/logs-stream", nil)
	ctx, cancel := withTimeout(req.Context(), 50*time.Millisecond)
	defer cancel()
	req = req.WithContext(ctx)

	w := httptest.NewRecorder()
	srv.handleLogsStream(w, req)

	if ct := w.Header().Get("Content-Type"); ct != "text/event-stream" {
		t.Errorf("Content-Type = %q, want text/event-stream", ct)
	}
	if cc := w.Header().Get("Cache-Control"); cc != "no-cache" {
		t.Errorf("Cache-Control = %q, want no-cache", cc)
	}
}

func TestLogsStream_ExistingLogsOnConnect(t *testing.T) {
	srv, st, _ := newTestServer(t)
	st.AddLog(model.LogEntry{Timestamp: time.Unix(2, 0), Level: "error", Message: "既存ログ2"})
	st.AddLog(model.LogEntry{Timestamp: time.Unix(1, 0), Level: "info", Message: "既存ログ1"})

	req := httptest.NewRequest(http.MethodGet, "/api/logs-stream", nil)
	ctx, cancel := withTimeout(req.Context(), 50*time.Millisecond)
	defer cancel()
	req = req.WithContext(ctx)

	w := httptest.NewRecorder()
	srv.handleLogsStream(w, req)

	body := w.Body.String()
	if !strings.Contains(body, "既存ログ1") {
		t.Error("接続時の既存ログ1がSSEに含まれていない")
	}
	if !strings.Contains(body, "既存ログ2") {
		t.Error("接続時の既存ログ2がSSEに含まれていない")
	}
	if strings.Index(body, "既存ログ1") >= strings.Index(body, "既存ログ2") {
		t.Error("履歴は古い順に送信する必要があります")
	}
	page := httptest.NewRecorder()
	srv.handleLogs(page, httptest.NewRequest(http.MethodGet, "/logs", nil))
	html := page.Body.String()
	if !strings.Contains(html, "既存ログ2") || strings.Index(html, "既存ログ2") >= strings.Index(html, "既存ログ1") {
		t.Error("初期画面は新しい順に表示する必要があります")
	}
}

func TestLogsStream_ReadySentinel(t *testing.T) {
	srv, st, _ := newTestServer(t)
	st.AddLog(model.LogEntry{Timestamp: time.Now(), Level: "info", Message: "既存ログ"})

	req := httptest.NewRequest(http.MethodGet, "/api/logs-stream", nil)
	ctx, cancel := withTimeout(req.Context(), 50*time.Millisecond)
	defer cancel()
	req = req.WithContext(ctx)

	w := httptest.NewRecorder()
	srv.handleLogsStream(w, req)

	body := w.Body.String()
	if !strings.Contains(body, "event: ready") {
		t.Error("既存ログ送信後に event: ready が含まれていない")
	}
	// readyは既存ログの後に来る
	readyIdx := strings.Index(body, "event: ready")
	logIdx := strings.Index(body, "既存ログ")
	if readyIdx < logIdx {
		t.Error("event: ready が既存ログより前に来ている")
	}
}

func TestLogsStream_EventFormat(t *testing.T) {
	srv, st, _ := newTestServer(t)
	st.AddLog(model.LogEntry{Timestamp: time.Now(), Level: "info", Message: "フォーマットテスト"})

	req := httptest.NewRequest(http.MethodGet, "/api/logs-stream", nil)
	ctx, cancel := withTimeout(req.Context(), 50*time.Millisecond)
	defer cancel()
	req = req.WithContext(ctx)

	w := httptest.NewRecorder()
	srv.handleLogsStream(w, req)

	body := w.Body.String()
	for _, line := range strings.Split(body, "\n") {
		if strings.HasPrefix(line, "data: ") {
			return
		}
	}
	t.Error("SSEのdata行が見つからない")
}
