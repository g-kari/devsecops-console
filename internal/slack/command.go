package slack

import (
	"context"
	"fmt"
	"github.com/g-kari/dependabot-alert-notice/internal/store"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/notification"
	"github.com/g-kari/dependabot-alert-notice/internal/policy"
	slackgo "github.com/slack-go/slack"
)

const commandHelp = "/devsecops coverage でDependabotの確認状況、/devsecops status で通知設定、/devsecops summary owner/repo で未解決件数とAI評価状況を確認できます。"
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
	if (len(args) == 1 || len(args) == 2) && (args[0] == "coverage" || args[0] == "監視範囲") {
		if c.store == nil {
			return unavailable
		}
		source := "dependabot"
		if len(args) == 2 {
			source = args[1]
			switch source {
			case "dependabot", "github_code_scanning", "github_secret_scanning":
			default:
				return commandHelp
			}
		}
		ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
		defer cancel()
		at := time.Now().UTC()
		page, err := c.store.MonitoringCoverage(ctx, store.ConnectorStatusQuery{Source: source, AsOf: at, Limit: 1}, &snapshot, at)
		if err != nil {
			return unavailable
		}
		summary := page.MonitoringSummary(cfg.Targets)
		latest, err := c.configSource()
		if err != nil || latest.Revision != snapshot.Revision || latest.Config.Slack.ChannelID != cmd.ChannelID || !slices.Contains(latest.Config.Slack.CommandUserIDs, cmd.UserID) {
			return unavailable
		}
		label := "収集元の記録済み監視対象"
		if source == "dependabot" {
			if page.CurrentPolicyRevision != nil && (page.InventoryState == "known_empty" || page.InventoryState == "not_configured") {
				label = fmt.Sprintf("現在の監視設定（設定版 %d、過去の対象は含まない）", *page.CurrentPolicyRevision)
			} else if page.CurrentPolicyRevision != nil && page.Revision != nil {
				label = fmt.Sprintf("現在の監視対象（設定版 %d）に該当する記録済み証拠（台帳版 %d、現在の取得成功は未確認）", *page.CurrentPolicyRevision, *page.Revision)
			} else {
				label = "監視対象の設定・記録済み証拠（現在の取得成功は未確認）"
			}
		}
		return source + " ／ " + label + "（個別リポジトリ、収集主体別）\n" + summary
	}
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
	return "保存済みのDependabot通知対象（0件でも取得成功は未確認。監視範囲は /devsecops coverage）\n" + notification.Build(records, cfg, owner, repo).CompactText()
}
