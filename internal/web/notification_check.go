package web

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"regexp"
	"strconv"
)

const testNotice = "【テスト】DevSecOps Console の通知設定を確認しています。対応は不要です。"

var discordDestination = regexp.MustCompile(`^https://discord(app)?[.]com/api/webhooks/[0-9]+/[a-zA-Z0-9._-]+$`)
var slackDestination = regexp.MustCompile(`^[CG][A-Z0-9]+$`)

// Only a direct local console can request a single fixed message. Never take
// the destination, credentials or message from the browser.
func (s *Server) notificationTestHandler(client *http.Client) http.Handler {
	return http.NewCrossOriginProtection().Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if !localAISettingsRequest(r) || r.Header.Get("X-Notification-Test") != "confirm" || r.URL.RawQuery != "" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 1024)
		if !validCSRF(w, r) {
			return
		}
		f := r.PostForm
		if len(f) != 3 || len(f["csrf_token"]) != 1 || len(f["revision"]) != 1 || len(f["provider"]) != 1 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		snapshot, err := s.ConfigurationSnapshot()
		if err != nil || strconv.FormatUint(snapshot.Revision, 10) != f.Get("revision") {
			w.WriteHeader(http.StatusConflict)
			return
		}
		cfg := snapshot.Config
		provider := f.Get("provider")
		var endpoint string
		var payload map[string]string
		switch provider {
		case "slack":
			if !slackDestination.MatchString(cfg.Slack.ChannelID) || cfg.Slack.BotToken == "" {
				w.WriteHeader(http.StatusUnprocessableEntity)
				return
			}
			endpoint = "https://slack.com/api/chat.postMessage"
			payload = map[string]string{"channel": cfg.Slack.ChannelID, "text": testNotice}
		case "discord":
			endpoint = cfg.Discord.WebhookURL
			if !discordDestination.MatchString(endpoint) {
				w.WriteHeader(http.StatusUnprocessableEntity)
				return
			}
			payload = map[string]string{"content": testNotice}
		default:
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		var body bytes.Buffer
		if err := json.NewEncoder(&body).Encode(payload); err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		req, err := http.NewRequestWithContext(r.Context(), http.MethodPost, endpoint, &body)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		req.Header.Set("Content-Type", "application/json")
		if provider == "slack" {
			req.Header.Set("Authorization", "Bearer "+cfg.Slack.BotToken)
		}
		res, err := client.Do(req)
		if err != nil {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		defer func() { _ = res.Body.Close() }()
		if provider == "slack" {
			var result struct{ OK bool }
			if res.StatusCode != 200 || json.NewDecoder(io.LimitReader(res.Body, 65536)).Decode(&result) != nil || !result.OK {
				w.WriteHeader(http.StatusBadGateway)
				return
			}
		} else if res.StatusCode != 204 && res.StatusCode != 200 {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
}
