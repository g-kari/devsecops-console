package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"path/filepath"
	"strings"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/linear"
	"github.com/g-kari/dependabot-alert-notice/internal/model"
)

// OpenConsoleStore opens an existing console database without creating or
// migrating tables. The regular application owns schema upgrades.
func OpenConsoleStore(path string, readOnly bool) (*Store, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("resolve console DB: %w", err)
	}
	name := filepath.ToSlash(abs)
	if !strings.HasPrefix(name, "/") {
		name = "/" + name
	}
	uri := url.URL{Scheme: "file", Path: name, RawQuery: "mode=rw"}
	if readOnly {
		uri.RawQuery = "mode=ro"
	}
	db, err := sql.Open("sqlite", uri.String())
	if err != nil {
		return nil, fmt.Errorf("open console DB: %w", err)
	}
	db.SetMaxOpenConns(1)
	var count int
	err = db.QueryRow(`SELECT count(*) FROM sqlite_master WHERE type='table'
		AND name IN ('app_migrations','findings','assets','events','linear_links','investigation_revisions','investigation_members')`).Scan(&count)
	if err != nil || count != 7 {
		_ = db.Close()
		return nil, errors.New("対応する DB を確認できません。対象のパスと更新後の本体の初回起動を確認してください")
	}
	return &Store{db: db}, nil
}

// LinearLink is a team-scoped receipt. An empty identifier requires reconciliation.
type LinearLink struct {
	Issue      linear.Issue
	RecordedAt time.Time
	Revision   int64
}

// LinearLinks reads local references only. Opening the console never calls Linear.
func (s *Store) LinearLinks(ctx context.Context, findingID string) ([]LinearLink, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	rows, err := s.db.QueryContext(ctx, `SELECT team_id,team_key,issue_id,identifier,issue_url,state_name,recorded_at,revision
		FROM linear_links WHERE finding_id=? ORDER BY team_key,team_id`, findingID)
	if err != nil {
		return nil, fmt.Errorf("read Linear links: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var links []LinearLink
	for rows.Next() {
		var link LinearLink
		var at string
		i := &link.Issue
		if err := rows.Scan(&i.Team.ID, &i.Team.Key, &i.ID, &i.Identifier, &i.URL, &i.State.Name, &at, &link.Revision); err != nil {
			return nil, fmt.Errorf("read Linear link: %w", err)
		}
		link.RecordedAt, err = time.Parse(time.RFC3339Nano, at)
		if err != nil {
			return nil, fmt.Errorf("read Linear timestamp: %w", err)
		}
		links = append(links, link)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate Linear links: %w", err)
	}
	return links, nil
}

// ReserveLinear atomically binds an approved, still active finding to one UUID.
// Commit locally before contacting Linear, without keeping a DB lock during I/O.
func (s *Store) ReserveLinear(ctx context.Context, finding model.Finding, team linear.Team, actor, approval string) (string, error) {
	id, err := securityID()
	if err != nil {
		return "", fmt.Errorf("reserve Linear id: %w", err)
	}
	issue := linear.Issue{ID: id, Team: team}
	if err := s.insertLinear(ctx, finding, issue, actor, approval); err != nil {
		return "", err
	}
	return id, nil
}

// RetryLinear reuses a previously reserved UUID after explicit review.
// The revision prevents replaying a retry approval or racing a confirmed sync.
func (s *Store) RetryLinear(ctx context.Context, finding model.Finding, prior LinearLink, actor, approval string) error {
	i := prior.Issue
	if !linear.UUID(i.ID) || !linear.UUID(i.Team.ID) || !linear.UUID(actor) || i.Identifier != "" || len(approval) != 64 {
		return errors.New("invalid Linear retry")
	}
	body, err := json.Marshal(finding)
	if err != nil {
		return fmt.Errorf("prepare Linear retry: %w", err)
	}
	return s.writeLinear(ctx, finding.ID, actor, "linear.retry", approval, i, func(tx *sql.Tx, at string) (sql.Result, error) {
		return tx.ExecContext(ctx, `UPDATE linear_links SET recorded_at=?,revision=revision+1
			WHERE finding_id=? AND team_id=? AND issue_id=? AND identifier='' AND revision=?
			AND EXISTS (SELECT 1 FROM findings WHERE id=? AND body_json=? AND source_status='active'
			AND triage_status NOT IN ('closed','risk_accepted'))`,
			at, finding.ID, i.Team.ID, i.ID, prior.Revision, finding.ID, string(body))
	})
}

// LinkLinear associates a verified, existing issue without modifying it.
func (s *Store) LinkLinear(ctx context.Context, finding model.Finding, issue linear.Issue, actor string) error {
	if !issue.Matches(issue.Team.ID, issue.ID) {
		return errors.New("invalid Linear receipt")
	}
	return s.insertLinear(ctx, finding, issue, actor, "")
}

func (s *Store) insertLinear(ctx context.Context, finding model.Finding, i linear.Issue, actor, approval string) error {
	if !linear.UUID(i.Team.ID) || !linear.UUID(actor) || (i.Identifier == "" && len(approval) != 64) {
		return errors.New("invalid Linear destination or approval")
	}
	body, err := json.Marshal(finding)
	if err != nil {
		return fmt.Errorf("prepare Linear finding: %w", err)
	}
	kind := "linear.linked"
	if i.Identifier == "" {
		kind = "linear.reserved"
	}
	return s.writeLinear(ctx, finding.ID, actor, kind, approval, i, func(tx *sql.Tx, at string) (sql.Result, error) {
		return tx.ExecContext(ctx, `INSERT INTO linear_links(finding_id,team_id,team_key,issue_id,identifier,issue_url,state_name,recorded_at)
			SELECT id,?,?,?,?,?,?,? FROM findings WHERE id=? AND body_json=?
			AND (?<>'' OR (source_status='active' AND triage_status NOT IN ('closed','risk_accepted')))
			ON CONFLICT(finding_id,team_id) DO NOTHING`,
			i.Team.ID, i.Team.Key, i.ID, i.Identifier, i.Link(), i.State.Name, at, finding.ID, string(body), i.Identifier)
	})
}

// RefreshLinear saves a verified receipt only if no more recent sync won the race.
func (s *Store) RefreshLinear(ctx context.Context, findingID string, prior LinearLink, i linear.Issue, actor string) error {
	if !linear.UUID(actor) || !i.Matches(prior.Issue.Team.ID, prior.Issue.ID) {
		return errors.New("unexpected Linear issue or team")
	}
	kind := "linear.synced"
	if prior.Issue.Identifier == "" {
		kind = "linear.confirmed"
	}
	return s.writeLinear(ctx, findingID, actor, kind, prior.Issue.Identifier, i, func(tx *sql.Tx, at string) (sql.Result, error) {
		return tx.ExecContext(ctx, `UPDATE linear_links SET team_key=?,identifier=?,issue_url=?,state_name=?,recorded_at=?,revision=revision+1
			WHERE finding_id=? AND team_id=? AND issue_id=? AND revision=?`,
			i.Team.Key, i.Identifier, i.Link(), i.State.Name, at, findingID, i.Team.ID, i.ID, prior.Revision)
	})
}

func (s *Store) writeLinear(ctx context.Context, findingID, actor, kind, before string, i linear.Issue, write func(*sql.Tx, string) (sql.Result, error)) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin Linear change: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	now := time.Now().UTC()
	at := now.Format(time.RFC3339Nano)
	result, err := write(tx, at)
	if err != nil {
		return fmt.Errorf("save Linear change: %w", err)
	}
	count, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("check Linear change: %w", err)
	}
	if count != 1 {
		return errors.New("対象が更新済み、対応対象外、または同じチームに登録済みです。再確認してください")
	}
	id, err := securityID()
	if err != nil {
		return fmt.Errorf("generate Linear event ID: %w", err)
	}
	e := model.Event{
		ID: id, EntityID: findingID, Actor: "linear:" + actor, Timestamp: now, EventType: kind,
		BeforeRef: before, AfterRef: i.Team.ID + "/" + i.ID + "/" + i.Identifier,
	}
	body, err := json.Marshal(e)
	if err != nil {
		return fmt.Errorf("encode Linear event: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO events(id,entity_id,event_type,actor,timestamp,before_ref,after_ref,body_json)
		VALUES(?,?,?,?,?,?,?,?)`, id, findingID, kind, e.Actor, at, e.BeforeRef, e.AfterRef, string(body)); err != nil {
		return fmt.Errorf("audit Linear change: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit Linear change: %w", err)
	}
	return nil
}
