package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/g-kari/dependabot-alert-notice/internal/linear"
	"github.com/g-kari/dependabot-alert-notice/internal/model"
	"github.com/g-kari/dependabot-alert-notice/internal/store"
)

type linearAPI interface {
	Destination(context.Context, string) (string, linear.Team, error)
	Lookup(context.Context, string, string) (string, linear.Issue, error)
	Create(context.Context, string, string, string, string) (linear.Issue, error)
}

type linearOptions struct {
	action, finding, team, issue, approve, title, retryID string
}

const linearUsage = "linear check [--team <UUID>]\nlinear preview|create|link|sync --finding <UUID> [--team <UUID>] [--db store.db] [--title 件名] [--approve 確認コード] [--issue DEV-42] [--retry-id <予約 UUID>]"

func runLinearCLI(args []string, out io.Writer) error {
	if len(args) == 0 || args[0] == "--help" || args[0] == "-h" {
		_, err := fmt.Fprintln(out, linearUsage)
		return err
	}
	o := linearOptions{action: args[0]}
	fs := flag.NewFlagSet("linear "+o.action, flag.ContinueOnError)
	fs.SetOutput(out)
	fs.StringVar(&o.team, "team", os.Getenv("LINEAR_TEAM_ID"), "Linear チーム UUID")
	var dbPath string
	if o.action != "check" {
		fs.StringVar(&dbPath, "db", "store.db", "本体の既存の data_path")
		fs.StringVar(&o.finding, "finding", "", "対象の Finding UUID")
		fs.StringVar(&o.issue, "issue", "", "link で関連付ける既存の Issue 番号または UUID")
		fs.StringVar(&o.title, "title", "", "preview と create で使用する任意の件名")
		fs.StringVar(&o.retryID, "retry-id", "", "未作成と確認できた場合だけ再利用する予約 UUID")
		fs.StringVar(&o.approve, "approve", "", "create で指定する preview の確認コード")
	}
	if err := fs.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return errors.New(linearUsage)
	}
	o.finding, o.team = strings.ToLower(o.finding), strings.ToLower(o.team)
	if fs.NArg() != 0 || !o.valid() {
		return errors.New(linearUsage)
	}
	client, err := linear.New(os.Getenv("LINEAR_API_KEY"))
	if err != nil {
		return err
	}
	var db *store.Store
	if o.action != "check" {
		if fi, err := os.Stat(dbPath); err != nil || !fi.Mode().IsRegular() {
			return errors.New("--db には本体で使用中の SQLite ファイルを指定してください")
		}
		db, err = store.OpenConsoleStore(dbPath, o.action == "preview")
		if err != nil {
			return fmt.Errorf("対象の DB を開けません: %w", err)
		}
		defer func() { _ = db.Close() }()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 35*time.Second)
	defer cancel()
	result, err := runLinear(ctx, db, client, o)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(out, result)
	return err
}

func (o linearOptions) valid() bool {
	if o.action == "check" {
		return linear.UUID(o.team) && o.finding == "" && o.issue == "" && o.approve == "" && o.title == "" && o.retryID == ""
	}
	if !linear.UUID(o.finding) || !linear.UUID(o.team) {
		return false
	}
	if o.retryID != "" && (!linear.UUID(o.retryID) || (o.action != "preview" && o.action != "create")) {
		return false
	}
	switch o.action {
	case "create", "preview":
		return o.issue == "" && ((o.action == "create" && len(o.approve) == 64) || (o.action == "preview" && o.approve == "")) &&
			utf8.RuneCountInString(o.title) <= 150 && strings.IndexFunc(o.title, unicode.IsControl) < 0 && strings.TrimSpace(o.title) == o.title
	case "link":
		return linear.IssueRef(o.issue) && o.approve == "" && o.title == ""
	case "sync":
		return o.issue == "" && o.approve == "" && o.title == ""
	}
	return false
}

var linearCVE = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,19}$`)

// Only an opaque ID and a canonical public advisory identifier are projected.
// Never include raw titles, source URLs, asset names, evidence or local notes.
func linearDraft(f model.Finding, title string) (string, string) {
	description := "DevSecOps Console の対応一覧で対象を確認してください。\nFinding ID: " + f.ID
	subject := "検出事項"
	if linearCVE.MatchString(f.VulnerabilityID) {
		subject = f.VulnerabilityID
		description += "\n" + subject
	}
	if title == "" {
		title = fmt.Sprintf("[DevSecOps] %sの対応確認 (%s)", subject, f.ID[:8])
	}
	return title, description
}

func linearDestination(ctx context.Context, api linearAPI, id string) (string, linear.Team, error) {
	actor, team, err := api.Destination(ctx, id)
	if err != nil {
		return "", linear.Team{}, fmt.Errorf("送信先チームの確認: %w", err)
	}
	if team.ID != id || !linear.UUID(actor) {
		return "", linear.Team{}, errors.New("チームまたは実行者が一致しません")
	}
	return actor, team, nil
}

func runLinear(ctx context.Context, db *store.Store, api linearAPI, o linearOptions) (string, error) {
	if !o.valid() {
		return "", errors.New(linearUsage)
	}
	if o.action == "check" {
		_, team, err := linearDestination(ctx, api, o.team)
		if err != nil {
			return "", err
		}
		return fmt.Sprintf("Linear チーム %s (%s) の読み取りを確認しました。起票権限は未確認です。", team.Key, team.ID), nil
	}
	detail, err := db.GetFindingDetail(ctx, o.finding)
	if err != nil {
		return "", fmt.Errorf("対象案件の取得: %w", err)
	}
	f := detail.Finding.Finding
	if f.ID != o.finding {
		return "", errors.New("対象の Finding ID が一致しません")
	}
	links, err := db.LinearLinks(ctx, o.finding)
	if err != nil {
		return "", err
	}
	var existing store.LinearLink
	for _, link := range links {
		if link.Issue.Team.ID == o.team {
			existing = link
			break
		}
	}
	if o.action == "sync" {
		if existing.Issue.ID == "" {
			return "", errors.New("このチームに関連付けた Issue はありません")
		}
		actor, issue, err := api.Lookup(ctx, o.team, existing.Issue.ID)
		if err != nil {
			return "", fmt.Errorf("照合できません。保存済みの関連は維持します: %w", err)
		}
		if err := db.RefreshLinear(ctx, f.ID, existing, issue, actor); err != nil {
			return "", fmt.Errorf("照合結果の保存: %w", err)
		}
		return linearReceipt(issue), nil
	}
	if existing.Issue.Identifier != "" {
		return "", fmt.Errorf("登録済みです: %s", linearReceipt(existing.Issue))
	}
	if o.retryID != existing.Issue.ID {
		if existing.Issue.ID == "" {
			return "", errors.New("該当する予約はありません")
		}
		return "", fmt.Errorf("作成結果が未確認です。再送せず linear sync で照合してください (Issue UUID %s)", existing.Issue.ID)
	}
	if o.action == "link" {
		actor, issue, err := api.Lookup(ctx, o.team, o.issue)
		if err != nil {
			return "", fmt.Errorf("既存 Issue の確認: %w", err)
		}
		if !issue.Matches(o.team, o.issue) {
			return "", errors.New("指定した Linear の関連付け先が一致しません")
		}
		if err := db.LinkLinear(ctx, f, issue, actor); err != nil {
			return "", fmt.Errorf("関連付けの保存: %w", err)
		}
		return linearReceipt(issue), nil
	}
	if f.SourceStatus != model.SourceStatusActive || f.TriageStatus == model.TriageStatusClosed || f.TriageStatus == model.TriageStatusRiskAccepted {
		return "", errors.New("現在の状態では新規起票できません")
	}
	actor, team, err := linearDestination(ctx, api, o.team)
	if err != nil {
		return "", err
	}
	title, description := linearDraft(f, o.title)
	// Bind the review to the whole local snapshot, not just the public fields.
	payload, err := json.Marshal([]any{"linear.issueCreate.v1", actor, team, f, title, description, o.retryID, existing.Revision})
	if err != nil {
		return "", fmt.Errorf("起票内容の生成: %w", err)
	}
	approval := fmt.Sprintf("%x", sha256.Sum256(payload))
	if o.action == "preview" {
		label := "新規 Issue 1件"
		if o.retryID != "" {
			label = "再試行 (Issue UUID " + o.retryID + ")。未作成を確認できた場合のみ、同じ UUID で Issue"
		}
		return fmt.Sprintf("送信前の確認（この操作では起票しません）\nチーム: %s (%s)\n実行者: %s\n件名: %s\n本文:\n%s\n\n%sを作成する場合は同じ引数で linear create に変更し、次を追加してください。\n--approve %s", team.Key, team.ID, actor, title, description, label, approval), nil
	}
	if o.approve != approval {
		return "", errors.New("確認コードが一致しません。linear preview で最新の対象と送信内容を確認してください")
	}
	id := o.retryID
	if id == "" {
		id, err = db.ReserveLinear(ctx, f, team, actor, approval)
	} else {
		err = db.RetryLinear(ctx, f, existing, actor, approval)
	}
	if err != nil {
		return "", fmt.Errorf("起票の予約: %w", err)
	}
	issue, err := api.Create(ctx, team.ID, id, title, description)
	if err == nil {
		prior := store.LinearLink{Issue: linear.Issue{ID: id, Team: team}, Revision: existing.Revision + 1}
		err = db.RefreshLinear(ctx, f.ID, prior, issue, actor)
	}
	if err != nil {
		return "", fmt.Errorf("作成結果が未確認です。再送せず linear sync で照合してください (Issue UUID %s): %w", id, err)
	}
	return linearReceipt(issue), nil
}

func linearReceipt(i linear.Issue) string {
	return fmt.Sprintf("%s  %s  %s", i.Identifier, i.State.Name, i.Link())
}
