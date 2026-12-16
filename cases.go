package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os/user"
	"strings"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/store"
)

func caseDate(dst *time.Time) func(string) error {
	return func(value string) error {
		parsed, err := time.Parse(time.RFC3339, value)
		if err != nil {
			return fmt.Errorf("時刻の解析: %w", err)
		}
		if parsed.IsZero() {
			return errors.New("時刻が未設定です")
		}
		*dst = parsed
		return nil
	}
}

type caseView struct {
	store.Investigation
	Overdue         bool              `json:"overdue"`
	ExceptionStates map[string]string `json:"exception_states"`
}

func viewCase(c store.Investigation, at time.Time) caseView {
	v := caseView{Investigation: c, Overdue: c.Overdue(at)}
	v.ExceptionStates = make(map[string]string, len(c.Exceptions))
	for id, note := range c.Exceptions {
		v.ExceptionStates[id] = note.State(at)
	}
	return v
}

func runCaseCLI(args []string, out io.Writer) error {
	if len(args) == 0 || args[0] == "--help" || args[0] == "-h" {
		_, err := fmt.Fprintln(out, "case create|update|exception|revoke|list|show --help （操作手順は docs/cases.md）")
		return err
	}
	cmd := store.InvestigationChange{Action: args[0]}
	flags := flag.NewFlagSet("case "+cmd.Action, flag.ContinueOnError)
	flags.SetOutput(out)
	path := flags.String("db", "store.db", "既存のコンソールDB")
	readOnly := cmd.Action == "list" || cmd.Action == "show"
	if !readOnly {
		flags.StringVar(&cmd.Reason, "reason", "", "記録理由（必須）")
	}
	if cmd.Action != "create" && cmd.Action != "list" {
		flags.StringVar(&cmd.ID, "id", "", "案件ID")
		if !readOnly {
			flags.IntVar(&cmd.Revision, "revision", 0, "確認済みの最新版番号")
		}
	}
	var ids, finding string
	var offset, before int
	switch cmd.Action {
	case "create", "update":
		if cmd.Action == "create" {
			flags.StringVar(&cmd.Name, "name", "", "案件名")
			flags.StringVar(&ids, "findings", "", "検出ID（カンマ区切り）")
		} else {
			flags.StringVar(&cmd.Status, "status", "", "triaged / in_progress / closed")
		}
		flags.StringVar(&cmd.Owner, "owner", "", "担当")
		flags.Func("due", "対応期限（RFC3339）", caseDate(&cmd.Due))
		flags.StringVar(&cmd.Next, "next", "", "次の行動")
	case "exception", "revoke":
		flags.StringVar(&cmd.Target, "finding", "", "対象の検出ID（1件）")
		if cmd.Action == "exception" {
			flags.Func("until", "記録の失効時刻（RFC3339）", caseDate(&cmd.Until))
			flags.StringVar(&cmd.Approver, "approver", "", "別途承認した人の参照")
			flags.StringVar(&cmd.Evidence, "evidence", "", "承認済みの証拠参照")
			flags.StringVar(&cmd.Control, "control", "", "補完策")
			flags.StringVar(&cmd.Review, "review", "", "見直し条件")
		}
	case "show":
		flags.IntVar(&before, "before", 0, "指定した版より前の履歴を取得")
	case "list":
		flags.StringVar(&finding, "finding", "", "検出IDを指定して絞り込み")
		flags.IntVar(&offset, "offset", 0, "先頭から読み飛ばす件数")
	default:
		return errors.New("案件の操作が不明です。case --help を確認してください")
	}
	if err := flags.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return fmt.Errorf("案件の引数: %w", err)
	}
	if flags.NArg() != 0 {
		return errors.New("案件の引数が余っています")
	}
	if cmd.Action == "create" {
		cmd.Findings = strings.Split(ids, ",")
		for i := range cmd.Findings {
			cmd.Findings[i] = strings.TrimSpace(cmd.Findings[i])
		}
	} else if cmd.Action != "list" && (cmd.ID == "" || (!readOnly && cmd.Revision < 1)) {
		return errors.New("案件IDと、変更時には最新版番号が必要です")
	}
	if !readOnly {
		actor, err := user.Current()
		if err != nil {
			return fmt.Errorf("操作主体の確認: %w", err)
		}
		cmd.Actor = actor.Username
	}
	db, err := store.OpenConsoleStore(*path, readOnly)
	if err != nil {
		return fmt.Errorf("案件DBの接続: %w", err)
	}
	defer func() { _ = db.Close() }()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	now := time.Now().UTC()
	var result any
	switch cmd.Action {
	case "show":
		history, err := db.InvestigationHistory(ctx, cmd.ID, before)
		if err != nil {
			return fmt.Errorf("案件の履歴取得: %w", err)
		}
		if len(history) == 0 && before == 0 {
			return errors.New("案件が見つかりません")
		}
		result = history
	case "list":
		current, err := db.CurrentInvestigations(ctx, finding, offset)
		if err != nil {
			return fmt.Errorf("案件の一覧取得: %w", err)
		}
		views := make([]caseView, 0, len(current))
		for _, c := range current {
			views = append(views, viewCase(c, now))
		}
		result = views
	default:
		saved, err := db.RecordInvestigation(ctx, cmd, now)
		if err != nil {
			return fmt.Errorf("案件の保存: %w", err)
		}
		result = viewCase(saved, now)
	}
	if err := json.NewEncoder(out).Encode(result); err != nil {
		return fmt.Errorf("案件の結果出力に失敗。再実行の前に case list で記録を確認してください: %w", err)
	}
	return nil
}
