package slack

import (
	"github.com/g-kari/dependabot-alert-notice/internal/config"
	"github.com/g-kari/dependabot-alert-notice/internal/model"
	"github.com/g-kari/dependabot-alert-notice/internal/store"
	slackgo "github.com/slack-go/slack"
	"strings"
	"testing"
	"time"
)

func TestConsoleCommandPrivateSummary(t *testing.T) {
	s := store.New()
	t.Cleanup(func() { _ = s.Close() })
	cfg := config.Defaults()
	cfg.Slack.ChannelID = "C1"
	cfg.NotificationInterval = time.Hour
	cfg.Targets = []config.Target{{Owner: "org"}}
	c := New(cfg, s, nil)
	var revision uint64
	c.SetConfigSource(func() (config.Snapshot, error) { return config.Snapshot{Revision: revision, Config: *cfg}, nil })
	cmd := slackgo.SlashCommand{Command: "/devsecops", UserID: "U1", ChannelID: "C1", Text: "summary org/repo"}
	if c.commandText(cmd) != denied {
		t.Fatal("empty allowlist")
	}
	cfg.Slack.CommandUserIDs = []string{"U1"}
	for i, repo := range []string{"repo", "other"} {
		s.SaveObserved(&model.AlertRecord{Alert: model.Alert{Owner: "org", Repo: repo, Number: i + 1, Severity: model.SeverityHigh, PackageName: "secret-package"}, NotifiedAt: time.Now()})
	}
	for _, tc := range []struct{ channel, user, text, want string }{
		{"C1", "U1", "summary org/repo", "未解決: 1件"},
		{"C1", "U1", "未解決 org/repo", "High: 1"},
		{"C1", "U1", "status", "1h0m0s"},
		{"C1", "U1", "summary unknown/repo", denied},
		{"C1", "U2", "summary org/repo", denied},
		{"C2", "U1", "status", denied},
		{"C1", "U1", "summary <!channel>", commandHelp},
		{"C1", "U1", "merge 1", commandHelp},
	} {
		cmd.ChannelID, cmd.UserID, cmd.Text = tc.channel, tc.user, tc.text
		got := c.commandResponse(cmd)
		if got["response_type"] != "ephemeral" || !strings.Contains(got["text"], tc.want) || strings.Contains(got["text"], "secret-package") {
			t.Errorf("%v: %v", tc, got)
		}
	}
	cmd.Text = "summary org/repo"
	c.SetConfigSource(func() (config.Snapshot, error) {
		revision++
		return config.Snapshot{Revision: revision, Config: *cfg}, nil
	})
	if c.commandText(cmd) != unavailable {
		t.Fatal("configuration changed during query")
	}
}
