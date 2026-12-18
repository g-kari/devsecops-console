package store

import (
	"context"
	"database/sql"
	_ "embed"
	"encoding/json"
	"fmt"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/model"
)

//go:embed migrations/remediation.sql
var remediationSchema string

// RemediationWorkflow is an opt-in offline workflow. No HTTP or CLI route
// constructs one, and there is no production action provider.
type RemediationWorkflow struct {
	store    *Store
	provider RemediationProvider
}

// NewRemediationWorkflow initializes only the synthetic ledger. Startup and
// ordinary database migrations do not install it.
func NewRemediationWorkflow(ctx context.Context, s *Store, provider RemediationProvider) (*RemediationWorkflow, error) {
	if s == nil || provider == nil {
		return nil, ErrRemediationDenied
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.db.ExecContext(ctx, remediationSchema); err != nil {
		return nil, fmt.Errorf("initialize remediation history: %w", err)
	}
	return &RemediationWorkflow{s, provider}, nil
}

// Plan persists the local preview for review. Replaying the same request
// returns its current state without renewing approval or calling the provider.
func (w *RemediationWorkflow) Plan(ctx context.Context, a RemediationAccess, d RemediationDraft) (RemediationRecord, error) {
	return w.transition(ctx, a, RemediationRecord{Key: RemediationKey{ID: d.ID}, Preview: RemediationPreview{Draft: d}}, "plan",
		func(r *RemediationRecord, at time.Time) (bool, error) {
			if r.Revision != 0 {
				if r.Preview.Draft != d || r.Preview.Proposer != a.actor() {
					return false, ErrRemediationConflict
				}
				return false, nil
			}
			r.State = "pending_approval"
			return true, nil
		})
}

// Approve signs off on the exact reviewed key until an exclusive deadline.
func (w *RemediationWorkflow) Approve(ctx context.Context, a RemediationAccess, key RemediationKey, until time.Time) (RemediationRecord, error) {
	if !securityTime(until) {
		return RemediationRecord{}, ErrRemediationConflict
	}
	return w.transition(ctx, a, RemediationRecord{Key: key, ExpiresAt: until.UTC()}, "approve",
		func(r *RemediationRecord, at time.Time) (bool, error) {
			if r.State != "pending_approval" || r.Preview.Proposer == a.actor() {
				return false, ErrRemediationDenied
			}
			r.Approver, r.State = a.actor(), "approved"
			return true, nil
		})
}

// Cancel withdraws only an unexecuted proposal. An uncertain result must
// remain available for lookup, even when the approval has since expired.
func (w *RemediationWorkflow) Cancel(ctx context.Context, a RemediationAccess, key RemediationKey) (RemediationRecord, error) {
	return w.transition(ctx, a, RemediationRecord{Key: key}, "cancel",
		func(r *RemediationRecord, at time.Time) (bool, error) {
			if (r.State != "pending_approval" && r.State != "approved") ||
				(r.Preview.Proposer != a.actor() && r.Approver != a.actor()) {
				return false, ErrRemediationDenied
			}
			r.State = "cancelled"
			return true, nil
		})
}

// History returns the authorized, oldest-first decision trail of one action.
func (w *RemediationWorkflow) History(ctx context.Context, a RemediationAccess, id string) ([]RemediationRecord, error) {
	return w.records(ctx, a, RemediationDraft{ID: id})
}

// ForFinding returns the latest revision of each action for this exact case
// member, even after the case closes or the candidate leaves the board.
func (w *RemediationWorkflow) ForFinding(ctx context.Context, a RemediationAccess, caseID, findingID string) ([]RemediationRecord, error) {
	return w.records(ctx, a, RemediationDraft{CaseID: caseID, FindingID: findingID})
}

func (w *RemediationWorkflow) records(ctx context.Context, a RemediationAccess, d RemediationDraft) ([]RemediationRecord, error) {
	w.store.mu.RLock()
	defer w.store.mu.RUnlock()
	tx, err := w.store.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, fmt.Errorf("begin remediation history: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	query, args := `SELECT body_json FROM remediation_revisions WHERE action_id=? ORDER BY revision`, []any{d.ID}
	if d.ID == "" {
		query = `SELECT body_json FROM remediation_revisions h
			WHERE json_extract(body_json,'$.Preview.Draft.CaseID')=?
			AND json_extract(body_json,'$.Preview.Draft.FindingID')=?
			AND revision=(SELECT max(revision) FROM remediation_revisions WHERE action_id=h.action_id)
			ORDER BY h.rowid`
		args = []any{d.CaseID, d.FindingID}
	}
	records, err := readSecurityPageItems[RemediationRecord](ctx, tx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("read remediation history: %w", err)
	}
	r := RemediationRecord{Preview: RemediationPreview{Draft: d}}
	if len(records) > 0 {
		r = records[len(records)-1]
	} else if d.ID != "" {
		return nil, ErrRemediationDenied
	}
	assets, target, err := remediationAssets(ctx, tx, r.Preview.Draft)
	if err != nil {
		return nil, err
	}
	for _, record := range records {
		if target != record.Preview.Target.AssetID || record.Preview.Draft.CaseID != r.Preview.Draft.CaseID ||
			record.Preview.Draft.FindingID != r.Preview.Draft.FindingID {
			return nil, ErrRemediationDenied
		}
	}
	if _, err := a.authorize(assets, "history", r); err != nil {
		return nil, err
	}
	return records, nil
}

type remediationChange func(*RemediationRecord, time.Time) (bool, error)

// transition loads the immutable head, checks access, applies one change and
// commits it with its event. Provider calls always happen outside this lock.
func (w *RemediationWorkflow) transition(ctx context.Context, a RemediationAccess, input RemediationRecord, step string, change remediationChange) (RemediationRecord, error) {
	var none RemediationRecord
	if !securityUUID(input.Key.ID) {
		return none, ErrRemediationConflict
	}
	w.store.mu.Lock()
	defer w.store.mu.Unlock()
	tx, err := w.store.db.BeginTx(ctx, nil)
	if err != nil {
		return none, fmt.Errorf("begin remediation: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	heads, err := readSecurityPageItems[RemediationRecord](ctx, tx, `SELECT body_json FROM remediation_revisions
		WHERE action_id=? ORDER BY revision DESC LIMIT 1`, input.Key.ID)
	if err != nil {
		return none, fmt.Errorf("read remediation head: %w", err)
	}
	r := input
	if len(heads) == 0 {
		if step != "plan" {
			return none, ErrRemediationConflict
		}
	} else {
		r = heads[0]
		key, err := r.Preview.key()
		if err != nil {
			return none, err
		}
		if key != r.Key || (step != "plan" && input.Key != key) {
			return none, ErrRemediationConflict
		}
		if step == "approve" {
			r.ExpiresAt = input.ExpiresAt
		}
	}
	assets, target, err := remediationAssets(ctx, tx, r.Preview.Draft)
	if err != nil {
		return none, err
	}
	at, err := a.authorize(assets, step, r)
	if err != nil {
		return none, err
	}
	if r.Revision > 0 && r.Preview.Target.AssetID != target {
		return none, ErrRemediationDenied
	}
	if r.Revision == 0 || step == "approve" || step == "execute" {
		proposer := r.Preview.Proposer
		if r.Revision == 0 {
			proposer = a.actor()
		}
		p, err := remediationPreview(ctx, tx, r.Preview.Draft, target, proposer, at)
		if err != nil {
			return none, err
		}
		key, err := p.key()
		if err != nil {
			return none, err
		}
		if r.Revision > 0 && key != r.Key {
			return none, ErrRemediationConflict
		}
		r.Preview, r.Key = p, key
	}
	write, err := change(&r, at)
	if err != nil {
		return none, err
	}
	if write {
		r.Revision++
		r.Actor, r.Step, r.At = a.actor(), step, at
		r.EventID, err = securityID()
		if err != nil {
			return none, fmt.Errorf("generate remediation event: %w", err)
		}
		if err := appendRemediation(ctx, tx, r); err != nil {
			return none, err
		}
	}
	now, err := a.authorize(assets, step, r)
	if err != nil || now.Before(at) {
		return none, ErrRemediationDenied
	}
	if (step == "approve" || step == "execute") && now.Sub(r.Preview.ObservedAt) > actionObservationWindow {
		return none, ErrRemediationConflict
	}
	if err := tx.Commit(); err != nil {
		return none, fmt.Errorf("commit remediation: %w", err)
	}
	return r, nil
}

func appendRemediation(ctx context.Context, tx *sql.Tx, r RemediationRecord) error {
	// A second ID or case cannot bypass an outstanding attempt on this
	// package, including after a crash before the receipt was committed.
	t := r.Preview.Target
	target := journalDigest([]byte(t.AssetID + "\x00" + t.Path + "\x00" + t.Ecosystem + "\x00" + t.Package))
	if r.State == "executing" {
		var busy bool
		err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM remediation_revisions h
			WHERE target_key=? AND revision=(SELECT max(revision) FROM remediation_revisions WHERE action_id=h.action_id)
			AND json_extract(body_json,'$.State') IN ('executing','unknown','succeeded'))`, target).Scan(&busy)
		if err != nil {
			return fmt.Errorf("check remediation reservation: %w", err)
		}
		if busy {
			return ErrRemediationConflict
		}
	}
	body, err := json.Marshal(r)
	if err != nil {
		return fmt.Errorf("encode remediation: %w", err)
	}
	event := model.Event{ID: r.EventID, EntityID: "remediation:" + r.Key.ID, Actor: "web:" + r.Actor, Timestamp: r.At,
		EventType: "remediation." + r.Step, BeforeRef: r.Key.Digest, AfterRef: journalDigest(body)}
	audit, err := json.Marshal(event)
	if err != nil {
		return fmt.Errorf("encode remediation event: %w", err)
	}
	if err := insertRemediationRow(ctx, tx, `INSERT INTO events(id,entity_id,event_type,actor,timestamp,before_ref,after_ref,body_json)
		VALUES(?,?,?,?,?,?,?,?)`, event.ID, event.EntityID, event.EventType, event.Actor, event.Timestamp.Format(time.RFC3339Nano),
		event.BeforeRef, event.AfterRef, string(audit)); err != nil {
		return fmt.Errorf("audit remediation: %w", err)
	}
	var scan any
	if r.Step == "inspect" {
		scan = r.Check.RunID
	}
	if err := insertRemediationRow(ctx, tx, `INSERT INTO remediation_revisions(action_id,revision,event_id,target_key,scan_id,body_json)
		VALUES(?,?,?,?,?,?)`, r.Key.ID, r.Revision, r.EventID, target, scan, string(body)); err != nil {
		return fmt.Errorf("record remediation: %w", err)
	}
	return nil
}

func insertRemediationRow(ctx context.Context, tx *sql.Tx, query string, args ...any) error {
	result, err := tx.ExecContext(ctx, query, args...)
	if err != nil {
		return fmt.Errorf("insert remediation row: %w", err)
	}
	n, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("count remediation rows: %w", err)
	}
	if n != 1 {
		return ErrRemediationConflict
	}
	return nil
}
