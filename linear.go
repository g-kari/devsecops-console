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
	action, finding, team, issue, approve, title string
}

const linearUsage = "linear preview|create|link|sync --finding <UUID> --team <UUID> [--db store.db] [--title 件名] [--approve 確認コード] [--issue DEV-42]"

func runLinearCLI(args []string, out io.Writer) error {
	if len(args) == 0 || args[0] == "--help" || args[0] == "-h" {
		_, err := fmt.Fprintln(out, linearUsage)
		return err
	}
	o := linearOptions{action: args[0]}
	fs := flag.NewFlagSet("linear "+o.action, flag.ContinueOnError)
	fs.SetOutput(out)
	dbPath := fs.String("db", "store.db", "本体の既存の data_path")
	fs.StringVar(&o.finding, "finding", "", "対象の Finding UUID")
	fs.StringVar(&o.team, "team", os.Getenv("LINEAR_TEAM_ID"), "Linear チーム UUID")
	fs.StringVar(&o.issue, "issue", "", "link で関連付ける既存の Issue 番号または UUID")
	fs.StringVar(&o.title, "title", "", "preview と create で使用する任意の件名")
	fs.StringVar(&o.approve, "approve", "", "create で指定する preview の確認コード")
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
	if fi, err := os.Stat(*dbPath); err != nil || !fi.Mode().IsRegular() {
		return errors.New("--db には本体で使用中の SQLite ファイルを指定してください")
	}
	db, err := store.NewWithPath(*dbPath)
	if err != nil {
		return fmt.Errorf("Linear 用の DB を開けません: %w", err)
	}
	defer func() { _ = db.Close() }()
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
	if !linear.UUID(o.finding) || !linear.UUID(o.team) {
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

func runLinear(ctx context.Context, db *store.Store, api linearAPI, o linearOptions) (string, error) {
	if !o.valid() {
		return "", errors.New(linearUsage)
	}
	detail, err := db.GetFindingDetail(ctx, o.finding)
	if err != nil {
		return "", fmt.Errorf("Linear 対象の取得: %w", err)
	}
	f := detail.Finding.Finding
	if f.ID != o.finding {
		return "", errors.New("Finding ID が一致しません")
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
	if existing.Issue.ID != "" {
		if existing.Issue.Identifier == "" {
			return "", errors.New("作成結果が未確認です。再送せず linear sync で照合してください")
		}
		return "", fmt.Errorf("登録済みです: %s", linearReceipt(existing.Issue))
	}
	if o.action == "link" {
		actor, issue, err := api.Lookup(ctx, o.team, o.issue)
		if err != nil {
			return "", fmt.Errorf("既存 Issue の確認: %w", err)
		}
		if !issue.Matches(o.team, o.issue) {
			return "", errors.New("Linear の関連付け先が一致しません")
		}
		if err := db.LinkLinear(ctx, f, issue, actor); err != nil {
			return "", fmt.Errorf("関連付けの保存: %w", err)
		}
		return linearReceipt(issue), nil
	}
	if f.SourceStatus != model.SourceStatusActive || f.TriageStatus == model.TriageStatusClosed || f.TriageStatus == model.TriageStatusRiskAccepted {
		return "", errors.New("現在の状態では新規起票できません")
	}
	actor, team, err := api.Destination(ctx, o.team)
	if err != nil {
		return "", fmt.Errorf("Linear の送信先確認: %w", err)
	}
	if team.ID != o.team || !linear.UUID(actor) {
		return "", errors.New("チームまたは実行者が一致しません")
	}
	title, description := linearDraft(f, o.title)
	// Bind the review to the whole local snapshot, not just the public fields.
	payload, err := json.Marshal([]any{"linear.issueCreate.v1", actor, team, f, title, description})
	if err != nil {
		return "", fmt.Errorf("Linear の確認内容を生成: %w", err)
	}
	approval := fmt.Sprintf("%x", sha256.Sum256(payload))
	if o.action == "preview" {
		return fmt.Sprintf("送信前の確認（未作成）\nチーム: %s (%s)\n実行者: %s\n件名: %s\n本文:\n%s\n\n新規 Issue 1件を作成する場合は同じ引数で linear create に変更し、次を追加してください。\n--approve %s", team.Key, team.ID, actor, title, description, approval), nil
	}
	if o.approve != approval {
		return "", errors.New("確認コードが一致しません。linear preview で最新の対象と送信内容を確認してください")
	}
	id, err := db.ReserveLinear(ctx, f, team, actor, approval)
	if err != nil {
		return "", fmt.Errorf("起票の予約: %w", err)
	}
	issue, err := api.Create(ctx, team.ID, id, title, description)
	if err == nil {
		prior := store.LinearLink{Issue: linear.Issue{ID: id, Team: team}, Revision: 1}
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
