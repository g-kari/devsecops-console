package web

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type noticeMock func(*http.Request) (*http.Response, error)

func (m noticeMock) RoundTrip(r *http.Request) (*http.Response, error) { return m(r) }

func TestNotificationCheckOnlyUsesSavedDestinations(t *testing.T) {
	s, _, _ := newTestServer(t)
	s.cfg.ConfigRevision = 4
	s.cfg.Slack.ChannelID = "C12345"
	s.cfg.Slack.BotToken = "mock-secret"
	s.cfg.Discord.WebhookURL = "https://discord.com/api/webhooks/12345/mock-secret"
	calls := 0
	ok := true
	client := &http.Client{Transport: noticeMock(func(r *http.Request) (*http.Response, error) {
		calls++
		defer func() { _ = r.Body.Close() }()
		data, err := io.ReadAll(r.Body)
		if err != nil || !strings.Contains(string(data), testNotice) || strings.Contains(string(data), "mock-secret") || r.Method != "POST" {
			t.Fatal("unexpected payload")
		}
		status, body := 204, ""
		switch r.URL.String() {
		case "https://slack.com/api/chat.postMessage":
			if r.Header.Get("Authorization") != "Bearer mock-secret" || !strings.Contains(string(data), "C12345") {
				t.Fatal("wrong Slack configuration")
			}
			status, body = 200, `{"ok":true}`
			if !ok {
				body = `{"ok":false,"error":"mock-secret"}`
			}
		case s.cfg.Discord.WebhookURL:
			if r.Header.Get("Authorization") != "" {
				t.Fatal("unexpected header")
			}
		default:
			t.Fatal("unexpected endpoint")
		}
		return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body))}, nil
	})}
	h := s.notificationTestHandler(client)
	call := func(body, header string, remote bool, want int) {
		t.Helper()
		r := aiRequest("POST", body)
		r.URL.Path = "/settings/test-notification"
		r.Header.Set("X-Notification-Test", header)
		if remote {
			r.Header.Set("Forwarded", "for=example")
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != want || w.Body.Len() != 0 && strings.Contains(w.Body.String(), "mock-secret") {
			t.Fatalf("status %d want %d", w.Code, want)
		}
	}
	const prefix = "csrf_token=test-token&revision=4&provider="
	call(prefix+"slack", "", false, 403)
	call(prefix+"slack", "confirm", true, 403)
	call("provider=discord", "confirm", false, 403)
	call(prefix+"slack&channel=C2", "confirm", false, 400)
	call(prefix+"slack&provider=discord", "confirm", false, 400)
	call(strings.Replace(prefix, "revision=4", "revision=3", 1)+"slack", "confirm", false, 409)
	if calls != 0 {
		t.Fatal("unexpected delivery")
	}
	call(prefix+"slack", "confirm", false, 204)
	call(prefix+"discord", "confirm", false, 204)
	ok = false
	call(prefix+"slack", "confirm", false, 502)
	s.cfg.Discord.WebhookURL = "https://fixture.example/api/webhooks/12345/secret"
	call(prefix+"discord", "confirm", false, 422)
	if calls != 3 {
		t.Fatal("unexpected send count")
	}
}

func TestAppearanceSaveDoesNotNavigate(t *testing.T) {
	r := aiRequest("POST", "csrf_token=test-token&theme=dark&density=compact&detail=simple&size=large")
	r.URL.Path = "/settings/appearance"
	r.Header.Set("X-Display-Save", "1")
	w := httptest.NewRecorder()
	handleAppearance(w, r)
	if w.Code != 204 || w.Header().Get("X-Display-Token") != "test-token" || len(w.Header().Values("Set-Cookie")) != 4 || w.Header().Get("Location") != "" {
		t.Fatal("expected preference cookies without navigation")
	}
}
