package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"fmt"
	"strconv"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/findingtriage"
	"github.com/g-kari/dependabot-alert-notice/internal/model"
	"github.com/g-kari/dependabot-alert-notice/internal/webauth"
)

// ExceptionReviewCommand selects a recorded case period and observation.
// Scope, requester, reviewer, effective time and expiry are server-owned.
type ExceptionReviewCommand struct {
	CaseID, FindingID, ObservationID string
	CaseRevision, ExpectedRevision   int
	Action, Reason                   string
}

// ExceptionReview is one private, immutable decision for one finding.
// Period.Approver is the external case note, never the local review authority.
type ExceptionReview struct {
	ExceptionReviewCommand
	Revision, PeriodRevision   int
	DecisionID, Actor, Trigger string
	At                         time.Time
	Period                     ExceptionRecord
	Target                     ExceptionTarget
}

// ExceptionReviewPage separates historical decisions from their current effect.
type ExceptionReviewPage struct {
	Revision     int
	State, Cause string
	Entries      []ExceptionReview
}

func exceptionHead(ctx context.Context, tx *sql.Tx, id string) (ExceptionReview, error) {
	var r ExceptionReview
	rows, err := readSecurityPageItems[ExceptionReview](ctx, tx, `SELECT body_json FROM exception_reviews
		WHERE finding_id=? ORDER BY revision DESC LIMIT 1`, id)
	if err != nil {
		return r, fmt.Errorf("read exception head: %w", err)
	}
	if len(rows) == 1 {
		r = rows[0]
		if r.FindingID != id || r.Revision < 1 {
			return r, findingtriage.ErrException
		}
	}
	return r, nil
}

// Recheck returns the current immutable policy and a clock sampled after
// confirming the session. Include detached assets when reading private text.
func (c *exceptionCase) authorize(a FindingTriageAccess, op webauth.Operation, earliest time.Time) (time.Time, error) {
	if a.Recheck == nil {
		return time.Time{}, findingtriage.ErrUnauthorized
	}
	p, at, err := a.Recheck("asset:" + c.asset)
	if err != nil || !securityTime(at.UTC()) || at.Before(earliest) {
		return time.Time{}, findingtriage.ErrUnauthorized
	}
	for _, asset := range c.assets {
		if !p.Allows(a.Principal, "asset:"+asset, op, at) {
			return time.Time{}, findingtriage.ErrUnauthorized
		}
	}
	c.policy = p
	return at.UTC(), nil
}

// ReviewFindingException records a separate local decision on an existing
// case note in the synthetic ledger. No ordinary store installs that ledger.
func (s *Store) ReviewFindingException(ctx context.Context, cmd ExceptionReviewCommand, a FindingTriageAccess) (ExceptionReview, error) {
	var none ExceptionReview
	if !securityDigest(a.DecisionID) || !securityField(cmd.Reason, true, 512) || cmd.CaseRevision <= 0 || cmd.ExpectedRevision < 0 {
		return none, findingtriage.ErrInvalidCommand
	}
	op := webauth.ReviewException
	switch cmd.Action {
	case "request":
		op = webauth.RequestException
	case "approve", "reject", "revoke":
	default:
		return none, findingtriage.ErrInvalidCommand
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return none, fmt.Errorf("begin exception review: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	c, err := readExceptionCase(ctx, tx, cmd.CaseID, cmd.FindingID)
	if err != nil {
		return none, err
	}
	at, err := c.authorize(a, op, c.At)
	if err != nil {
		return none, err
	}
	head, err := exceptionHead(ctx, tx, cmd.FindingID)
	if err != nil {
		return none, err
	}
	if cmd.CaseRevision != c.Revision || cmd.ExpectedRevision != head.Revision || at.Before(head.At) {
		return none, findingtriage.ErrStaleRevision
	}
	if c.period(cmd.FindingID, at) != "in_period" {
		return none, findingtriage.ErrException
	}
	actor := fmt.Sprintf("web:%x", sha256.Sum256([]byte(a.Principal.Issuer+"\x00"+a.Principal.Subject)))
	r := ExceptionReview{ExceptionReviewCommand: cmd, DecisionID: a.DecisionID, Actor: actor, At: at, Revision: head.Revision + 1,
		Period: c.Exceptions[cmd.FindingID], PeriodRevision: c.periodRevision}
	if err := prepareExceptionReview(ctx, tx, c, head, &r); err != nil {
		return none, err
	}
	if err := appendExceptionReview(ctx, tx, r); err != nil {
		return none, err
	}
	final, err := c.authorize(a, op, at)
	if err != nil {
		return none, err
	}
	if !final.Before(r.Period.Until) {
		return none, findingtriage.ErrException
	}
	if err := tx.Commit(); err != nil {
		return none, fmt.Errorf("commit exception review: %w", err)
	}
	return r, nil
}

func prepareExceptionReview(ctx context.Context, tx *sql.Tx, c exceptionCase, head ExceptionReview, r *ExceptionReview) error {
	// There can be only one pending or effective approval per finding,
	// including when the same finding is attached to multiple cases.
	if head.Revision > 0 && head.CaseID != c.ID {
		if r.Action != "request" {
			return findingtriage.ErrException
		}
		old, err := readExceptionCase(ctx, tx, head.CaseID, r.FindingID)
		if err != nil {
			return err
		}
		if (head.Action == "request" || head.Action == "approve") && old.periodRevision == head.PeriodRevision && old.period(r.FindingID, r.At) == "in_period" {
			return findingtriage.ErrException
		}
	}
	state, cause, err := exceptionState(ctx, tx, c, head, r.At)
	if err != nil {
		return err
	}
	switch r.Action {
	case "request":
		if c.Status == "closed" || state == "pending" || state == "approved" {
			return findingtriage.ErrTransition
		}
		target, observed, err := exceptionTarget(ctx, tx, r.FindingID, r.At)
		if err != nil {
			return err
		}
		if observed != r.ObservationID || target.AssetID != c.asset {
			return findingtriage.ErrException
		}
		r.Target, r.Trigger = target, cause
	case "approve", "reject":
		if head.Actor == r.Actor {
			return findingtriage.ErrUnauthorized
		}
		if state != "pending" || head.CaseRevision != r.CaseRevision || head.ObservationID != r.ObservationID {
			return findingtriage.ErrException
		}
		r.Target = head.Target
	case "revoke":
		// A changed or no longer active source must not prevent revocation.
		if head.CaseID != c.ID || head.PeriodRevision != r.PeriodRevision || (head.Action != "approve" && head.Action != "request") {
			return findingtriage.ErrException
		}
		r.Target, r.ObservationID = head.Target, head.ObservationID
		if err := c.apply(InvestigationChange{Action: "revoke", ID: c.ID, Revision: c.Revision, Target: r.FindingID, Actor: r.Actor, Reason: r.Reason}, r.At); err != nil {
			return fmt.Errorf("revoke case exception: %w", err)
		}
		r.Period = c.Exceptions[r.FindingID]
		if err := appendReviewJSON(ctx, tx, c.Investigation, `INSERT INTO investigation_revisions(case_id,revision,body_json) VALUES(?,?,?)`, c.ID, c.Revision); err != nil {
			return err
		}
	}
	return nil
}

func appendExceptionReview(ctx context.Context, tx *sql.Tx, r ExceptionReview) error {
	e := model.Event{ID: r.DecisionID, Actor: r.Actor, Timestamp: r.At, EntityID: r.FindingID, EventType: "finding.exception_" + r.Action,
		BeforeRef: strconv.Itoa(r.Revision - 1), AfterRef: strconv.Itoa(r.Revision)}
	if err := appendReviewJSON(ctx, tx, e, `INSERT INTO events(id,entity_id,event_type,actor,timestamp,before_ref,after_ref,body_json)
		VALUES(?,?,?,?,?,?,?,?)`, e.ID, e.EntityID, e.EventType, e.Actor, e.Timestamp.Format(time.RFC3339Nano), e.BeforeRef, e.AfterRef); err != nil {
		return err
	}
	return appendReviewJSON(ctx, tx, r, `INSERT INTO exception_reviews(finding_id,revision,case_id,decision_id,body_json)
		VALUES(?,?,?,?,?)`, r.FindingID, r.Revision, r.CaseID, r.DecisionID)
}

func appendReviewJSON(ctx context.Context, tx *sql.Tx, value any, query string, args ...any) error {
	body, err := json.Marshal(value)
	if err != nil {
		return fmt.Errorf("encode exception review: %w", err)
	}
	if err := writeTriageRow(ctx, tx, query, append(args, string(body))...); err != nil {
		return fmt.Errorf("append exception review: %w", err)
	}
	return nil
}

// FindingExceptionHistory returns at most 20 entries for the selected case
// and finding. Its revision is shared by all reviews of this finding.
func (s *Store) FindingExceptionHistory(ctx context.Context, caseID, id string, before int, a FindingTriageAccess) (ExceptionReviewPage, error) {
	var none ExceptionReviewPage
	if before < 0 {
		return none, findingtriage.ErrInvalidCommand
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return none, fmt.Errorf("begin exception history: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	c, err := readExceptionCase(ctx, tx, caseID, id)
	if err != nil {
		return none, err
	}
	at, err := c.authorize(a, webauth.RequestException, c.At)
	if err != nil {
		return none, err
	}
	head, err := exceptionHead(ctx, tx, id)
	if err != nil {
		return none, err
	}
	entries, err := readSecurityPageItems[ExceptionReview](ctx, tx, `SELECT body_json FROM exception_reviews
		WHERE case_id=? AND finding_id=? AND (?=0 OR revision<?) ORDER BY revision DESC LIMIT 20`, caseID, id, before, before)
	if err != nil {
		return none, fmt.Errorf("read exception history: %w", err)
	}
	state, cause, err := exceptionState(ctx, tx, c, head, at)
	if err != nil {
		return none, err
	}
	final, err := c.authorize(a, webauth.RequestException, at)
	if err != nil {
		return none, err
	}
	if (state == "approved" || state == "pending" || state == "review_required") && !final.Before(head.Period.Until) {
		state, cause = "expired", "expired"
	}
	if state == "approved" && !c.reviewerActive(head.Actor) {
		state, cause = "review_required", "reviewer_changed"
	}
	return ExceptionReviewPage{Revision: head.Revision, State: state, Cause: cause, Entries: entries}, nil
}
