package slack

import (
	"context"
	"fmt"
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

func TestPrivateCoverageSummary(t *testing.T) {
	db := store.New()
	t.Cleanup(func() { _ = db.Close() })
	ctx := context.Background()
	at := time.Now().UTC().Add(-time.Minute)
	inv := store.ConnectorInventory{Source: "dependabot", Revision: 1, ValidFrom: at.Add(-time.Hour), ValidUntil: at.Add(time.Hour), State: "complete"}
	for i := range 21 {
		inv.Targets = append(inv.Targets, store.ConnectorTarget{Kind: "repository", Subject: "10000000-0000-4000-8000-000000000001", Scope: fmt.Sprintf("org/r%d", i)})
	}
	if err := db.SaveConnectorInventory(ctx, inv); err != nil {
		t.Fatal(err)
	}
	for i, target := range inv.Targets {
		if i == 19 {
			continue
		}
		run, err := db.StartIngestRun(ctx, inv.Source, target.Scope, at.Add(-time.Second))
		if err != nil {
			t.Fatal(err)
		}
		result, extent, count := "success", "full", new(0)
		if i == 18 {
			result, extent, count = "failed", "unknown", nil
		}
		if err := db.FinishIngestRun(ctx, run.ID, result, extent, "private_reason", at); err != nil {
			t.Fatal(err)
		}
		if err := db.RecordConnectorEvidence(ctx, store.ConnectorEvidence{Source: inv.Source, Revision: 1, Target: target, RunID: run.ID, PermissionDenied: i == 18, ResultCount: count}); err != nil {
			t.Fatal(err)
		}
	}
	cfg := config.Defaults()
	cfg.Slack.ChannelID = "C1"
	cfg.Slack.CommandUserIDs = []string{"U1"}
	cfg.Targets = []config.Target{{Owner: "org", Excludes: []string{"r20"}}}
	c := New(cfg, db, nil)
	c.SetConfigSource(func() (config.Snapshot, error) { return config.Snapshot{Revision: 2, Config: *cfg}, nil })
	cmd := slackgo.SlashCommand{Command: "/devsecops", UserID: "U1", ChannelID: "C1", Text: "coverage"}
	got := c.commandResponse(cmd)
	if got["response_type"] != "ephemeral" || !strings.Contains(got["text"], "設定版 2") || !strings.Contains(got["text"], "台帳版 1") || !strings.Contains(got["text"], "現在の取得成功は未確認") || !strings.Contains(got["text"], "対象不明（個別指定20件） ／ 確認成功18（うち0件確認18） ／ 権限不足1 ／ 未取得1") || strings.Contains(got["text"], "private_") || strings.Contains(got["text"], "org/") || !strings.Contains(got["text"], at.Format(time.RFC3339)) {
		t.Fatal(got)
	}
	cfg.Targets = nil
	for i := range 20 {
		cfg.Targets = append(cfg.Targets, config.Target{Owner: "org", Repo: fmt.Sprintf("r%d", i)})
	}
	got = c.commandResponse(cmd)
	if !strings.Contains(got["text"], "対象20 ／ 確認成功18（うち0件確認18） ／ 権限不足1 ／ 未取得1") {
		t.Fatal("explicit scope denominator lost")
	}
	cmd.UserID = "U2"
	if c.commandText(cmd) != denied {
		t.Error("unlisted user")
	}
	cmd.UserID = "U1"
	cmd.Text = "coverage trivy"
	if c.commandText(cmd) != commandHelp {
		t.Error("unexpected unscoped access")
	}
}

func TestPrivateIndependentInventorySummary(t *testing.T) {
	for _, source := range []string{"github_code_scanning", "github_secret_scanning"} {
		t.Run(source, func(t *testing.T) {
			db := store.New()
			t.Cleanup(func() { _ = db.Close() })
			ctx := context.Background()
			at := time.Now().UTC().Add(-time.Minute)
			inv := store.ConnectorInventory{Source: source, Revision: 1, ValidFrom: at.Add(-time.Hour), ValidUntil: at.Add(time.Hour), State: "complete", Targets: []store.ConnectorTarget{
				{Kind: "repository", Subject: "10000000-0000-4000-8000-000000000001", Scope: "fixture/first"},
				{Kind: "repository", Subject: "10000000-0000-4000-8000-000000000001", Scope: "fixture/second"},
			}}
			if err := db.SaveConnectorInventory(ctx, inv); err != nil {
				t.Fatal(err)
			}
			run, err := db.StartIngestRun(ctx, source, inv.Targets[0].Scope, at.Add(-time.Second))
			if err != nil {
				t.Fatal(err)
			}
			if err := db.FinishIngestRun(ctx, run.ID, "success", "full", "private_fixture", at); err != nil {
				t.Fatal(err)
			}
			if err := db.RecordConnectorEvidence(ctx, store.ConnectorEvidence{Source: source, Revision: 1, Target: inv.Targets[0], RunID: run.ID, ResultCount: new(0)}); err != nil {
				t.Fatal(err)
			}
			cfg := config.Defaults()
			cfg.Slack.ChannelID = "C1"
			cfg.Slack.CommandUserIDs = []string{"U1"}
			cfg.Targets = []config.Target{{Owner: "fixture", Repo: "first"}}
			c := New(cfg, db, nil)
			c.SetConfigSource(func() (config.Snapshot, error) { return config.Snapshot{Config: *cfg}, nil })
			cmd := slackgo.SlashCommand{Command: "/devsecops", UserID: "U1", ChannelID: "C1", Text: "coverage " + source}
			got := c.commandResponse(cmd)
			if got["response_type"] != "ephemeral" || !strings.Contains(got["text"], "収集元の記録済み監視対象") || !strings.Contains(got["text"], "対象2 ／ 確認成功1（うち0件確認1） ／ 権限不足0 ／ 未取得1") || strings.Contains(got["text"], "fixture/") || strings.Contains(got["text"], "private_fixture") {
				t.Fatalf("unexpected aggregate: %v", got)
			}
			cmd.UserID = "U2"
			if c.commandText(cmd) != denied {
				t.Fatal("unlisted user")
			}
		})
	}
}
