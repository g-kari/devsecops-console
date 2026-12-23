package web

import (
	"context"
	"errors"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/updater"
)

type updateFixture struct{ calls int }

func (f *updateFixture) Latest(context.Context) (updater.Release, error) {
	f.calls++
	return updater.Release{Tag: "v1.0.0", Body: "<script>example()</script>"}, nil
}
func (f *updateFixture) Download(context.Context, string, string, string) error {
	f.calls++
	return errors.New("unexpected download")
}

func TestUpdatesLocalReadOnlyStatus(t *testing.T) {
	s, _, _ := newTestServer(t)
	m := updater.NewMonitor("v1.0.0", "org/repo", time.Hour)
	s.SetUpdateMonitor(m)
	h := s.Handler()
	read := func(remote bool) string {
		t.Helper()
		r := httptest.NewRequest("GET", "http://localhost:8999/settings/updates", nil)
		r.RemoteAddr = "127.0.0.1:12345"
		if remote {
			r.Header.Set("X-Forwarded-For", "192.0.2.5")
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if remote && w.Code != 403 || !remote && w.Code != 200 || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("unexpected response %d", w.Code)
		}
		return w.Body.String()
	}
	if strings.Contains(read(true), "v1.0.0") || !strings.Contains(read(false), "初回確認待ち") {
		t.Fatal("local only")
	}
	f := new(updateFixture)
	u := updater.Updater{Current: "v1.0.0", Source: f, Monitor: m}
	if _, err := m.Attempt(t.Context(), u.Apply); err != nil {
		t.Fatal(err)
	}
	page := read(false)
	if !strings.Contains(page, "&lt;script&gt;example()") || strings.Contains(page, "<script>example()") || strings.Contains(page, "/api/logs-stream") || f.calls != 1 {
		t.Fatal("unsafe or active read")
	}
	_, err := m.Attempt(t.Context(), func(context.Context) (updater.Result, error) { return updater.Result{}, errors.New("private-fixture") })
	page = read(false)
	if err == nil || !strings.Contains(page, "最後に確認できた公開版") || !strings.Contains(page, "公開版の確認日時") || !strings.Contains(page, "表示は前回取得した情報です。") || !strings.Contains(page, "&lt;script&gt;example()") || !strings.Contains(page, "https://github.com/org/repo/releases/tag/v1.0.0") || !strings.Contains(page, "再試行予定") || strings.Contains(page, "private-fixture") || f.calls != 1 {
		t.Fatal("failure presentation")
	}
}
