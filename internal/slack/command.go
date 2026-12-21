package slack

import (
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/g-kari/dependabot-alert-notice/internal/notification"
	"github.com/g-kari/dependabot-alert-notice/internal/policy"
	slackgo "github.com/slack-go/slack"
)

const commandHelp = "/devsecops status で通知設定、/devsecops summary owner/repo で未解決件数とAI評価状況を確認できます。"
const denied = "この場所または利用者では実行できません。"
const unavailable = "現在確認できません。時間をおいて再試行してください。"

var repositoryName = regexp.MustCompile("^[a-zA-Z0-9-]{1,39}/[a-zA-Z0-9_.-]{1,100}$")

func (c *SlackClient) commandResponse(cmd slackgo.SlashCommand) map[string]string {
	return map[string]string{"response_type": "ephemeral", "text": c.commandText(cmd)}
}

func (c *SlackClient) commandText(cmd slackgo.SlashCommand) string {
	if cmd.Command != "/devsecops" || cmd.ChannelID == "" || cmd.ChannelID != c.channelID || cmd.UserID == "" || c.configSource == nil {
		return denied
	}
	snapshot, err := c.configSource()
	if err != nil {
		return unavailable
	}
	cfg := snapshot.Config
	if cfg.Slack.ChannelID != cmd.ChannelID || !slices.Contains(cfg.Slack.CommandUserIDs, cmd.UserID) {
		return denied
	}
	args := strings.Fields(cmd.Text)
	if len(args) == 1 && (args[0] == "status" || args[0] == "通知設定") {
		if cfg.NotificationInterval == 0 {
			return "Slack通知は即時通知に設定されています。"
		}
		return fmt.Sprintf("Slack通知の集約間隔は %s です。", cfg.NotificationInterval)
	}
	if len(args) != 2 || (args[0] != "summary" && args[0] != "未解決") || !repositoryName.MatchString(args[1]) {
		return commandHelp
	}
	owner, repo, _ := strings.Cut(args[1], "/")
	if !policy.IsMonitored(cfg.Targets, owner, repo) {
		return denied
	}
	if c.store == nil {
		return unavailable
	}
	records, err := c.store.NotificationRecords(owner, repo)
	if err != nil {
		return unavailable
	}
	latest, err := c.configSource()
	if err != nil || latest.Revision != snapshot.Revision {
		return unavailable
	}
	return "保存済みのDependabot通知対象（未取得の場合も0件）\n" + notification.Build(records, cfg, owner, repo).CompactText()
}
