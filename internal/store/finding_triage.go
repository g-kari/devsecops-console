package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/findingtriage"
	"github.com/g-kari/dependabot-alert-notice/internal/model"
	"github.com/g-kari/dependabot-alert-notice/internal/webauth"
)

//go:embed migrations/014_finding_triage.sql
var findingTriageSchema string

// FindingTriageAccess binds the command to a verified Web decision. Recheck
// must verify the same live session and return current policy with trusted
// time sampled after the authorization lookup. Plan uses that time for expiry.
// Exception resolves independent approval evidence, never a case note. Both
// callbacks run under the write lock and must not re-enter the store.
type FindingTriageAccess struct {
	DecisionID string
	Principal  webauth.SessionSnapshot
	Recheck    func(scope string) (*webauth.Policy, time.Time, error)
	Exception  func(id, findingID, scope string) (findingtriage.ApprovedException, error)
	// UseReviewedExceptions selects the synthetic SQLite authority exclusively.
	// It must resolve within this transaction, never via a second store read.
	UseReviewedExceptions bool
}

// WriteFindingTriage commits the local projection, event and private revision
// together. A replay returns only the original receipt, even after reopening.
func (s *Store) WriteFindingTriage(ctx context.Context, cmd findingtriage.Command, access FindingTriageAccess) (findingtriage.Receipt, error) {
	var none findingtriage.Receipt
	if !securityDigest(access.DecisionID) || access.Recheck == nil {
		return none, findingtriage.ErrUnauthorized
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return none, fmt.Errorf("begin finding triage: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	state, err := readTriageSnapshot(ctx, tx, cmd.FindingID)
	if err != nil {
		return none, err
	}
	prior, err := readTriageReceipt(ctx, tx, cmd.ID)
	if err != nil {
		return none, err
	}
	input := findingtriage.Input{Current: state, Command: cmd, Principal: access.Principal, Prior: prior}
	decision, err := access.plan(ctx, tx, &input)
	if err != nil {
		return none, err
	}
	if decision.Replay != nil {
		return *decision.Replay, nil
	}
	change := decision.Change
	if err := appendTriageChange(ctx, tx, access.DecisionID, change, input.Exception); err != nil {
		return none, fmt.Errorf("stage finding triage: %w", err)
	}
	// Account for waiting on SQLite. Re-evaluate the same preimage before
	// committing, including revocation or replacement of an approval.
	previous := input.Exception
	if _, err := access.plan(ctx, tx, &input); err != nil {
		return none, err
	}
	if input.Now.Before(change.Audit.At) {
		return none, findingtriage.ErrUnauthorized
	}
	if previous != nil && (input.Exception == nil || !previous.EffectiveAt.Equal(input.Exception.EffectiveAt) ||
		!previous.ExpiresAt.Equal(input.Exception.ExpiresAt)) {
		return none, findingtriage.ErrException
	}
	if err := tx.Commit(); err != nil {
		return none, fmt.Errorf("commit finding triage: %w", err)
	}
	return change.Receipt, nil
}

func (a FindingTriageAccess) plan(ctx context.Context, tx *sql.Tx, in *findingtriage.Input) (findingtriage.Decision, error) {
	var err error
	in.Policy, in.Now, err = a.Recheck(in.Current.Scope)
	if err != nil {
		return findingtriage.Decision{}, fmt.Errorf("recheck finding triage: %w", err)
	}
	// Only resolve an approval for a valid, authorized new risk decision.
	// Receipt reads require current access, but never renew the exception.
	in.Exception = nil
	d, err := findingtriage.Plan(*in)
	if !errors.Is(err, findingtriage.ErrException) {
		return d, err
	}
	if a.UseReviewedExceptions {
		evidence, err := reviewedException(ctx, tx, a, in)
		if err != nil {
			return findingtriage.Decision{}, err
		}
		in.Exception = &evidence
		return findingtriage.Plan(*in)
	}
	if a.Exception == nil {
		return d, err
	}
	evidence, err := a.Exception(in.Command.ExceptionID, in.Current.FindingID, in.Current.Scope)
	if err != nil {
		return findingtriage.Decision{}, fmt.Errorf("resolve triage exception: %w", err)
	}
	in.Exception = &evidence
	in.Policy, in.Now, err = a.Recheck(in.Current.Scope)
	if err != nil {
		return findingtriage.Decision{}, fmt.Errorf("recheck triage after exception lookup: %w", err)
	}
	return findingtriage.Plan(*in)
}

func readTriageSnapshot(ctx context.Context, tx *sql.Tx, id string) (findingtriage.Snapshot, error) {
	var state findingtriage.Snapshot
	var asset, at string
	err := tx.QueryRowContext(ctx, `
		SELECT f.id,f.asset_id,f.triage_status,coalesce(r.revision,0),coalesce(r.owner,''),
		       coalesce(r.exception_id,''),coalesce(e.timestamp,'')
		FROM findings f JOIN assets a ON a.id=f.asset_id
		LEFT JOIN finding_triage_revisions r ON r.finding_id=f.id AND r.revision=(
			SELECT max(revision) FROM finding_triage_revisions WHERE finding_id=f.id)
		LEFT JOIN events e ON e.id=r.decision_id AND e.entity_id=f.id AND e.event_type='finding.triage_status_changed'
		WHERE f.id=? AND json_extract(f.body_json,'$.id')=f.id AND json_extract(f.body_json,'$.asset_id')=a.id
			AND json_extract(a.body_json,'$.id')=a.id AND json_extract(f.body_json,'$.triage_status')=f.triage_status
			AND ((r.revision IS NULL AND f.triage_status='new') OR
			     (r.asset_id=a.id AND r.status=f.triage_status AND e.id IS NOT NULL))`, id).
		Scan(&state.FindingID, &asset, &state.Status, &state.Revision, &state.Owner, &state.ExceptionID, &at)
	if errors.Is(err, sql.ErrNoRows) {
		return state, findingtriage.ErrInvalidSnapshot
	}
	if err != nil {
		return state, fmt.Errorf("read finding triage: %w", err)
	}
	state.Scope = "asset:" + asset
	if state.Revision > 0 {
		state.UpdatedAt, err = time.Parse(time.RFC3339Nano, at)
		if err != nil {
			return state, fmt.Errorf("read triage timestamp: %w", err)
		}
	}
	return state, nil
}

func readTriageReceipt(ctx context.Context, tx *sql.Tx, key string) (findingtriage.ReceiptLookup, error) {
	var r findingtriage.Receipt
	var digest []byte
	var at string
	// A missing event on an existing key must fail the read, never look like
	// an unused key. No Finding filter here: command IDs span the workspace.
	err := tx.QueryRowContext(ctx, `SELECT r.command_id,r.fingerprint,r.revision,r.status,e.timestamp
		FROM finding_triage_revisions r LEFT JOIN events e ON e.id=r.decision_id AND e.entity_id=r.finding_id
			AND e.event_type='finding.triage_status_changed' WHERE r.command_id=?`, key).
		Scan(&r.CommandID, &digest, &r.NewRevision, &r.Status, &at)
	if errors.Is(err, sql.ErrNoRows) {
		return findingtriage.ReceiptLookup{Complete: true}, nil
	}
	if err != nil {
		return findingtriage.ReceiptLookup{}, fmt.Errorf("read triage receipt: %w", err)
	}
	r.AppliedAt, err = time.Parse(time.RFC3339Nano, at)
	if err != nil || len(digest) != len(r.Fingerprint) {
		return findingtriage.ReceiptLookup{}, findingtriage.ErrReceiptUnavailable
	}
	copy(r.Fingerprint[:], digest)
	return findingtriage.ReceiptLookup{Complete: true, Receipt: &r}, nil
}

func appendTriageChange(ctx context.Context, tx *sql.Tx, id string, c *findingtriage.Change, exception *findingtriage.ApprovedException) error {
	a := c.Audit
	actor := sha256.Sum256([]byte(a.Issuer + "\x00" + a.Actor))
	e := model.Event{ID: id, EntityID: a.FindingID, EventType: "finding.triage_status_changed",
		Actor: fmt.Sprintf("web:%x", actor), Timestamp: a.At,
		BeforeRef: strconv.FormatUint(a.OldRevision, 10), AfterRef: strconv.FormatUint(a.NewRevision, 10)}
	body, err := json.Marshal(e)
	if err != nil {
		return fmt.Errorf("encode triage event: %w", err)
	}
	var start, end string
	if exception != nil {
		start, end = exception.EffectiveAt.UTC().Format(time.RFC3339Nano), exception.ExpiresAt.UTC().Format(time.RFC3339Nano)
	}
	// Keep both representations in sync for source re-ingestion and SQL filters.
	if err := writeTriageRow(ctx, tx, `UPDATE findings SET triage_status=?,body_json=json_set(body_json,'$.triage_status',?)
		WHERE id=? AND 'asset:'||asset_id=? AND triage_status=?
			AND (SELECT coalesce(max(revision),0) FROM finding_triage_revisions WHERE finding_id=findings.id)=?`,
		a.To, a.To, a.FindingID, c.Before.Scope, a.From, a.OldRevision); err != nil {
		return fmt.Errorf("update triage projection: %w", err)
	}
	if err := writeTriageRow(ctx, tx, `INSERT INTO events(id,entity_id,event_type,actor,timestamp,before_ref,after_ref,body_json)
		VALUES(?,?,?,?,?,?,?,?)`, e.ID, e.EntityID, e.EventType, e.Actor, e.Timestamp.Format(time.RFC3339Nano),
		e.BeforeRef, e.AfterRef, string(body)); err != nil {
		return fmt.Errorf("append triage event: %w", err)
	}
	return writeTriageRow(ctx, tx, `INSERT INTO finding_triage_revisions
		(finding_id,asset_id,revision,decision_id,command_id,fingerprint,previous_status,status,
		 owner,reason,evidence_ref,exception_id,exception_start,exception_end)
		SELECT id,asset_id,?,?,?,?,?,?,?,?,?,?,?,? FROM findings WHERE id=? AND 'asset:'||asset_id=?`,
		a.NewRevision, id, c.Receipt.CommandID, c.Receipt.Fingerprint[:], a.From, a.To,
		a.Owner, a.Reason, a.EvidenceRef, a.ExceptionID, start, end, a.FindingID, c.Before.Scope)
}

func writeTriageRow(ctx context.Context, tx *sql.Tx, query string, args ...any) error {
	result, err := tx.ExecContext(ctx, query, args...)
	if err != nil {
		return fmt.Errorf("write triage row: %w", err)
	}
	n, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("count changed triage rows: %w", err)
	}
	if n != 1 {
		return fmt.Errorf("unexpected triage write count: %d", n)
	}
	return nil
}
