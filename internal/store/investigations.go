package store

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

//go:embed migrations/011_investigations.sql
var investigationSchema string

// Investigation is one immutable revision of a local case.
type Investigation struct {
	ID         string                     `json:"id"`
	Revision   int                        `json:"revision"`
	Findings   []string                   `json:"findings"`
	Name       string                     `json:"name"`
	Owner      string                     `json:"owner"`
	Status     string                     `json:"status"`
	Due        time.Time                  `json:"due"`
	Next       string                     `json:"next"`
	Action     string                     `json:"action"`
	Actor      string                     `json:"actor"`
	Reason     string                     `json:"reason"`
	At         time.Time                  `json:"at"`
	Target     string                     `json:"target"`
	Exceptions map[string]ExceptionRecord `json:"exceptions"`
}

// ExceptionRecord references an external decision for one finding. It never
// changes the finding, approves a workflow, or pauses the case deadline.
type ExceptionRecord struct {
	Approver string    `json:"approver"`
	Evidence string    `json:"evidence"`
	Control  string    `json:"control"`
	Review   string    `json:"review"`
	Reason   string    `json:"reason"`
	Start    time.Time `json:"start"`
	Until    time.Time `json:"until"`
	Revoked  time.Time `json:"revoked"`
}

// InvestigationChange specifies a single explicit command. Revision is the
// last observed revision for every command except create.
type InvestigationChange struct {
	Action, ID, Actor, Reason string
	Revision                  int
	Findings                  []string
	Name, Owner, Status, Next string
	Due                       time.Time

	Target, Approver, Evidence, Control, Review string
	Until                                       time.Time
}

// InvestigationSummary limits web output to case references and timing.
type InvestigationSummary struct {
	ID        string
	Status    string
	Due       time.Time
	Overdue   bool
	Exception string
	Until     time.Time
}

// Overdue evaluates the case deadline independently of all exception notes.
func (c Investigation) Overdue(at time.Time) bool {
	return c.Status != "closed" && !at.Before(c.Due)
}

// State returns the recorded period's state at the supplied time.
func (e ExceptionRecord) State(at time.Time) string {
	switch {
	case !e.Revoked.IsZero() && !at.Before(e.Revoked):
		return "revoked"
	case at.Before(e.Start):
		return "pending"
	case !at.Before(e.Until):
		return "expired"
	default:
		return "in_period"
	}
}

func validCaseText(values ...string) bool {
	for _, v := range values {
		if strings.TrimSpace(v) == "" || !utf8.ValidString(v) || len(v) > 512 || strings.IndexFunc(v, unicode.IsControl) >= 0 {
			return false
		}
	}
	return true
}

func (c *Investigation) apply(change InvestigationChange, now time.Time) error {
	if now.IsZero() || now.Before(c.At) || !validCaseText(change.Actor, change.Reason) {
		return errors.New("調査案件の記録時刻、操作主体または理由が不正です")
	}
	if c.ID != change.ID || c.Revision != change.Revision {
		return errors.New("調査案件の版が異なります。最新の記録を確認してください")
	}
	switch change.Action {
	case "create":
		if c.Revision != 0 || !validCaseText(change.Name, change.Owner) || change.Due.IsZero() {
			return errors.New("新規案件には案件名、担当、期限が必要です")
		}
		if len(change.Findings) < 1 || len(change.Findings) > 30 || !validCaseText(change.Findings...) {
			return errors.New("対象の検出IDを1〜30件指定してください")
		}
		c.Findings = slices.Clone(change.Findings)
		slices.Sort(c.Findings)
		if len(slices.Compact(c.Findings)) != len(c.Findings) {
			return errors.New("対象の検出IDが重複しています")
		}
		c.Name, c.Owner, c.Status, c.Due = change.Name, change.Owner, "new", change.Due.UTC()
	case "update":
		if c.Status == "closed" {
			return errors.New("終了した調査案件は変更できません")
		}
		if change.Owner == "" && change.Status == "" && change.Due.IsZero() && change.Next == "" {
			return errors.New("変更内容がありません")
		}
		if change.Owner != "" {
			if !validCaseText(change.Owner) {
				return errors.New("担当が不正です")
			}
			c.Owner = change.Owner
		}
		if !change.Due.IsZero() {
			if change.Due.After(c.Due) {
				return errors.New("調査案件の期限は延長できません")
			}
			c.Due = change.Due.UTC()
		}
		switch change.Status {
		case "":
		case "triaged", "in_progress", "closed":
			c.Status = change.Status
		default:
			return errors.New("調査案件の状態が不正です")
		}
	case "exception", "revoke":
		if !slices.Contains(c.Findings, change.Target) {
			return errors.New("例外の対象は案件内の検出IDを1件指定してください")
		}
		record, exists := c.Exceptions[change.Target]
		active := exists && record.State(now) == "in_period"
		if change.Action == "revoke" {
			if !active {
				return errors.New("撤回できる期間内の例外記録がありません")
			}
			record.Revoked = now
		} else {
			if c.Status == "closed" || active || !change.Until.After(now) {
				return errors.New("案件の終了、期間の重複または失効日時を確認してください")
			}
			if !validCaseText(change.Approver, change.Evidence, change.Control, change.Review) {
				return errors.New("承認者、証拠参照、補完策、見直し条件が必要です")
			}
			record = ExceptionRecord{
				Approver: change.Approver, Evidence: change.Evidence, Control: change.Control,
				Review: change.Review, Reason: change.Reason, Start: now, Until: change.Until.UTC(),
			}
			if c.Exceptions == nil {
				c.Exceptions = make(map[string]ExceptionRecord)
			}
		}
		c.Exceptions[change.Target] = record
	default:
		return errors.New("調査案件の操作が不正です")
	}
	if change.Next != "" {
		if !validCaseText(change.Next) {
			return errors.New("次の行動が不正です")
		}
		c.Next = change.Next
	}
	c.Revision++
	c.Actor, c.At, c.Action = change.Actor, now, change.Action
	c.Reason, c.Target = change.Reason, change.Target
	return nil
}

// RecordInvestigation appends a case revision and atomically links all initial
// members. The existing source records are read only.
func (s *Store) RecordInvestigation(ctx context.Context, change InvestigationChange, now time.Time) (Investigation, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Investigation{}, fmt.Errorf("案件の記録開始: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	var c Investigation
	if change.Action != "create" {
		var body string
		err = tx.QueryRowContext(ctx, `SELECT body_json FROM investigation_revisions
			WHERE case_id=? ORDER BY revision DESC LIMIT 1`, change.ID).Scan(&body)
		if err != nil {
			return Investigation{}, fmt.Errorf("案件の最新版取得: %w", err)
		}
		if err := json.Unmarshal([]byte(body), &c); err != nil {
			return Investigation{}, fmt.Errorf("案件の解析: %w", err)
		}
	}
	if err := c.apply(change, now.UTC()); err != nil {
		return Investigation{}, fmt.Errorf("案件の入力確認: %w", err)
	}
	if change.Action == "create" {
		c.ID, err = securityID()
		if err != nil {
			return Investigation{}, fmt.Errorf("案件IDの生成: %w", err)
		}
	}
	body, err := json.Marshal(c)
	if err != nil {
		return Investigation{}, fmt.Errorf("案件の変換: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO investigation_revisions(case_id,revision,body_json)
		VALUES (?,?,?)`, c.ID, c.Revision, string(body)); err != nil {
		return Investigation{}, fmt.Errorf("案件の記録: %w", err)
	}
	if change.Action == "create" {
		for _, id := range c.Findings {
			result, err := tx.ExecContext(ctx, `INSERT INTO investigation_members(case_id,finding_id,asset_id)
				SELECT ?,id,asset_id FROM findings WHERE id=?`, c.ID, id)
			if err != nil {
				return Investigation{}, fmt.Errorf("案件の対象登録: %w", err)
			}
			count, err := result.RowsAffected()
			if err != nil {
				return Investigation{}, fmt.Errorf("案件の対象確認: %w", err)
			}
			if count != 1 {
				return Investigation{}, errors.New("指定された検出IDが存在しません")
			}
		}
	}
	if err := tx.Commit(); err != nil {
		return Investigation{}, fmt.Errorf("案件の記録確定: %w", err)
	}
	return c, nil
}

// InvestigationHistory returns up to 20 revisions in descending order.
func (s *Store) InvestigationHistory(ctx context.Context, id string, before int) ([]Investigation, error) {
	if !validCaseText(id) || before < 0 {
		return nil, errors.New("案件IDまたは履歴の開始位置が不正です")
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return querySecurity[Investigation](ctx, s.db, `SELECT body_json FROM investigation_revisions
		WHERE case_id=? AND (?=0 OR revision<?) ORDER BY revision DESC LIMIT 20`, id, before, before)
}

// CurrentInvestigations returns one page of current revisions for the local CLI.
// When a finding is specified the lookup starts from the membership index.
func (s *Store) CurrentInvestigations(ctx context.Context, finding string, offset int) ([]Investigation, error) {
	if offset < 0 {
		return nil, errors.New("案件の開始位置が不正です")
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if finding == "" {
		return querySecurity[Investigation](ctx, s.db, `SELECT body_json FROM investigation_revisions r
			WHERE revision=(SELECT max(revision) FROM investigation_revisions WHERE case_id=r.case_id)
			ORDER BY r.case_id LIMIT 20 OFFSET ?`, offset)
	}
	return querySecurity[Investigation](ctx, s.db, `SELECT r.body_json FROM investigation_members m
		JOIN investigation_revisions r ON r.case_id=m.case_id
		AND r.revision=(SELECT max(revision) FROM investigation_revisions WHERE case_id=m.case_id)
		WHERE m.finding_id=? ORDER BY m.case_id LIMIT 20 OFFSET ?`, finding, offset)
}

// FindingInvestigations returns the first 20 case summaries without private
// notes, names or unrelated exception decisions.
func (s *Store) FindingInvestigations(ctx context.Context, finding string, at time.Time) ([]InvestigationSummary, error) {
	if !validCaseText(finding) {
		return nil, errors.New("検出IDが不正です")
	}
	current, err := s.CurrentInvestigations(ctx, finding, 0)
	if err != nil {
		return nil, fmt.Errorf("案件の要約取得: %w", err)
	}
	result := make([]InvestigationSummary, 0, len(current))
	for _, c := range current {
		item := InvestigationSummary{ID: c.ID, Status: c.Status, Due: c.Due, Overdue: c.Overdue(at)}
		if record, ok := c.Exceptions[finding]; ok {
			item.Exception, item.Until = record.State(at), record.Until
		}
		result = append(result, item)
	}
	return result, nil
}
