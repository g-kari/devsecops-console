package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/model"
)

var (
	// ErrInvestigationScope conceals missing, detached and inconsistent targets.
	ErrInvestigationScope = errors.New("investigation scope unavailable")
	// ErrInvestigationConflict denotes a stale revision or disallowed transition.
	ErrInvestigationConflict = errors.New("investigation conflict")
	// ErrInvalidInvestigation denotes invalid command fields.
	ErrInvalidInvestigation = errors.New("invalid investigation command")
)

// InvestigationAccess binds a synthetic request to its entry Finding. Recheck
// verifies the current session and every original Asset together, including
// detached members. It runs under the store lock and must not re-enter it.
type InvestigationAccess struct {
	Anchor, DecisionID, ActorDigest string
	Recheck                         func([]InvestigationMember) (time.Time, error)
}

// InvestigationMember describes a current Finding independently of case status.
type InvestigationMember struct {
	FindingID       string             `json:"finding_id"`
	AssetID         string             `json:"asset_id"`
	Attached        bool               `json:"attached"`
	Source          string             `json:"source,omitempty"`
	SourceFindingID string             `json:"source_finding_id,omitempty"`
	SourceStatus    model.SourceStatus `json:"source_status"`
	TriageStatus    model.TriageStatus `json:"triage_status"`
}

// InvestigationTimeline separates current individual states from case revisions.
type InvestigationTimeline struct {
	Members []InvestigationMember `json:"members"`
	History []Investigation       `json:"history"`
}

// WriteAuditedInvestigation atomically appends a private revision and its
// case-level event. An exception or approval cannot be recorded by this path.
func (s *Store) WriteAuditedInvestigation(ctx context.Context, change InvestigationChange, access InvestigationAccess) (Investigation, error) {
	if !securityDigest(access.DecisionID) || !securityDigest(access.ActorDigest) || access.Recheck == nil {
		return Investigation{}, ErrInvestigationScope
	}
	switch change.Action {
	case "create":
		if change.ID != "" || change.Revision != 0 {
			return Investigation{}, ErrInvalidInvestigation
		}
	case "update", "comment", "decision", "detach", "reopen":
		if !securityUUID(change.ID) || change.Revision < 1 {
			return Investigation{}, ErrInvalidInvestigation
		}
	default:
		return Investigation{}, ErrInvalidInvestigation
	}
	change.Actor = "web:" + access.ActorDigest
	return s.recordInvestigation(ctx, change, time.Time{}, &access)
}

// AuthorizedInvestigationHistory reads at most 20 revisions and checks the
// original scope before reading private notes and again before returning them.
func (s *Store) AuthorizedInvestigationHistory(ctx context.Context, id string, before int, access InvestigationAccess) (InvestigationTimeline, error) {
	var none InvestigationTimeline
	if access.Recheck == nil || !securityUUID(id) || before < 0 {
		return none, ErrInvestigationScope
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return none, fmt.Errorf("begin investigation history: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	head, err := latestInvestigation(ctx, tx, id)
	if err != nil {
		return none, err
	}
	members, err := investigationMembers(ctx, tx, id, head.Findings, access.Anchor)
	if err != nil {
		return none, err
	}
	if _, err := access.Recheck(members); err != nil {
		return none, fmt.Errorf("authorize investigation history: %w", err)
	}
	rows, err := readSecurityPageItems[Investigation](ctx, tx, investigationHistorySQL, id, before, before)
	if err != nil {
		return none, fmt.Errorf("read investigation history: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return none, fmt.Errorf("finish investigation history: %w", err)
	}
	if _, err := access.Recheck(members); err != nil {
		return none, fmt.Errorf("recheck investigation history: %w", err)
	}
	return InvestigationTimeline{Members: members, History: rows}, nil
}

func latestInvestigation(ctx context.Context, tx *sql.Tx, id string) (Investigation, error) {
	var c Investigation
	var body string
	var revision int
	err := tx.QueryRowContext(ctx, `SELECT revision,body_json FROM investigation_revisions
		WHERE case_id=? ORDER BY revision DESC LIMIT 1`, id).Scan(&revision, &body)
	if errors.Is(err, sql.ErrNoRows) {
		return c, ErrInvestigationScope
	}
	if err != nil {
		return c, fmt.Errorf("read latest investigation: %w", err)
	}
	if err := json.Unmarshal([]byte(body), &c); err != nil {
		return c, fmt.Errorf("decode investigation: %w", err)
	}
	if c.ID != id || c.Revision != revision {
		return Investigation{}, ErrInvestigationScope
	}
	return c, nil
}

// Resolve the whole first revision against immutable membership pairs. An
// inner join alone could silently drop a detached or reassigned Asset.
func investigationMembers(ctx context.Context, tx *sql.Tx, id string, current []string, anchor string) ([]InvestigationMember, error) {
	if len(current) == 0 || len(current) > 30 || !slices.Contains(current, anchor) {
		return nil, ErrInvestigationScope
	}
	original := current
	if id != "" {
		var body string
		if err := tx.QueryRowContext(ctx, `SELECT body_json FROM investigation_revisions WHERE case_id=? AND revision=1`, id).Scan(&body); err != nil {
			return nil, fmt.Errorf("read original investigation: %w", err)
		}
		var first Investigation
		if err := json.Unmarshal([]byte(body), &first); err != nil {
			return nil, fmt.Errorf("decode original investigation: %w", err)
		}
		original = first.Findings
	}
	if len(original) > 30 || !slices.Contains(original, anchor) {
		return nil, ErrInvestigationScope
	}
	for _, finding := range current {
		if !slices.Contains(original, finding) {
			return nil, ErrInvestigationScope
		}
	}
	ids, err := json.Marshal(original)
	if err != nil {
		return nil, fmt.Errorf("encode investigation members: %w", err)
	}
	// Match projectFinding's latest observation ordering, without copying raw evidence.
	members, err := readSecurityPageItems[InvestigationMember](ctx, tx, `SELECT json_object(
		'finding_id',f.id,'asset_id',a.id,'source',o.source,'source_finding_id',o.source_finding_id,
		'source_status',f.source_status,'triage_status',f.triage_status)
		FROM json_each(?) requested JOIN findings f ON f.id=requested.value JOIN assets a ON a.id=f.asset_id
		LEFT JOIN observations o ON o.id=(SELECT id FROM observations WHERE finding_id=f.id
			ORDER BY `+securityTimeDescending("observed_at")+`, id DESC LIMIT 1)
		WHERE json_extract(f.body_json,'$.id')=f.id AND json_extract(f.body_json,'$.asset_id')=a.id
		AND json_extract(a.body_json,'$.id')=a.id
		AND (?='' OR EXISTS (SELECT 1 FROM investigation_members m
			WHERE m.case_id=? AND m.finding_id=f.id AND m.asset_id=a.id))
		ORDER BY f.id`, string(ids), id, id)
	if err != nil {
		return nil, fmt.Errorf("resolve investigation members: %w", err)
	}
	if len(members) != len(original) {
		return nil, ErrInvestigationScope
	}
	for i := range members {
		members[i].Attached = slices.Contains(current, members[i].FindingID)
	}
	return members, nil
}

// Select the latest transition within the observation's source. An event
// from another actor can neither establish recurrence nor hide valid evidence.
func confirmRecurrence(ctx context.Context, tx *sql.Tx, c Investigation) error {
	var closed, observed string
	err := tx.QueryRowContext(ctx, `SELECT json_extract(r.body_json,'$.at'),o.observed_at
		FROM investigation_revisions r JOIN findings f ON f.id=? AND f.source_status='active'
		JOIN observations o ON o.finding_id=f.id AND o.id=?
		JOIN events e ON e.rowid=(SELECT max(rowid) FROM events
			WHERE entity_id=f.id AND actor=o.source AND event_type='finding.source_status_changed')
		WHERE r.case_id=? AND json_extract(r.body_json,'$.status')='closed'
			AND json_extract(r.body_json,'$.action')='update'
			AND json_extract(e.body_json,'$.previous_source_status')='resolved'
			AND json_extract(e.body_json,'$.next_source_status')='active'
			AND json_extract(e.body_json,'$.observation_id')=o.id
			AND json_extract(e.body_json,'$.ingest_run_id')=o.ingest_run_id
			AND e.after_ref=o.fingerprint AND e.timestamp=o.observed_at
		ORDER BY r.revision DESC LIMIT 1`, c.Target, c.EvidenceRef, c.ID).Scan(&closed, &observed)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrInvestigationConflict
	}
	if err != nil {
		return fmt.Errorf("read recurrence evidence: %w", err)
	}
	end, err := time.Parse(time.RFC3339Nano, closed)
	if err != nil {
		return fmt.Errorf("parse case closure: %w", err)
	}
	at, err := time.Parse(time.RFC3339Nano, observed)
	if err != nil {
		return fmt.Errorf("parse recurrence observation: %w", err)
	}
	if !at.After(end) || at.After(c.At) {
		return ErrInvestigationConflict
	}
	return nil
}

func appendInvestigationEvent(ctx context.Context, tx *sql.Tx, c Investigation) error {
	e := model.Event{ID: c.DecisionID, EntityID: c.ID, EventType: "investigation." + c.Action, Actor: c.Actor,
		Timestamp: c.At, BeforeRef: strconv.Itoa(c.Revision - 1), AfterRef: strconv.Itoa(c.Revision)}
	body, err := json.Marshal(e)
	if err != nil {
		return fmt.Errorf("encode investigation event: %w", err)
	}
	return insertInvestigationRow(ctx, tx, `INSERT INTO events(id,entity_id,event_type,actor,timestamp,before_ref,after_ref,body_json)
		VALUES(?,?,?,?,?,?,?,?)`, e.ID, e.EntityID, e.EventType, e.Actor, e.Timestamp.Format(time.RFC3339Nano), e.BeforeRef, e.AfterRef, string(body))
}

func insertInvestigationRow(ctx context.Context, tx *sql.Tx, query string, args ...any) error {
	result, err := tx.ExecContext(ctx, query, args...)
	if err != nil {
		return fmt.Errorf("insert investigation row: %w", err)
	}
	count, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("count investigation rows: %w", err)
	}
	if count != 1 {
		return fmt.Errorf("unexpected investigation insert count: %d", count)
	}
	return nil
}
