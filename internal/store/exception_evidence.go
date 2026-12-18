package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/findingtriage"
	"github.com/g-kari/dependabot-alert-notice/internal/model"
	"github.com/g-kari/dependabot-alert-notice/internal/webauth"
)

// ExceptionTarget binds a review to the source-native identity. CanonicalKey
// can invalidate a binding but cannot authorize another finding with that key.
type ExceptionTarget struct {
	AssetID, Resource, Environment string
	Source, NativeID, CanonicalKey string
	CIRepository, CITarget         string
	Severity                       model.Severity
	RiskRevision                   int64
}

// Reuse the evidence selection and ambiguity checks of the action board.
// A newer identical observation need not invalidate an existing approval.
func exceptionTarget(ctx context.Context, tx *sql.Tx, id string, now time.Time) (ExceptionTarget, string, error) {
	var target ExceptionTarget
	rows, err := actionEvidenceRows(ctx, tx, ` FROM findings f JOIN assets a ON a.id=f.asset_id
		WHERE f.id=? AND json_extract(f.body_json,'$.severity')=f.severity
		AND json_extract(f.body_json,'$.source_status')=f.source_status
		AND json_extract(f.body_json,'$.canonical_key')=f.canonical_key
		AND json_extract(a.body_json,'$.id')=a.id`, "", id)
	if err != nil {
		return target, "", fmt.Errorf("query exception evidence: %w", err)
	}
	defer func() { _ = rows.Close() }()
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return target, "", fmt.Errorf("read exception evidence: %w", err)
		}
		return target, "", findingtriage.ErrException
	}
	item, err := scanActionEvidence(rows)
	if err != nil {
		return target, "", fmt.Errorf("scan exception evidence: %w", err)
	}
	if err := rows.Close(); err != nil {
		return target, "", fmt.Errorf("close exception evidence: %w", err)
	}
	if !item.Bound || item.SourceFindingID == "" || item.ObservedAt.After(now) || item.Result != model.IngestResultSuccess ||
		item.FinishedAt.Before(item.ObservedAt) || item.FinishedAt.After(now) || item.SourceStatus != model.SourceStatusActive {
		return target, "", findingtriage.ErrException
	}
	target = ExceptionTarget{AssetID: item.AssetID, Resource: item.AssetNativeID, Environment: item.AssetEnvironment,
		Source: item.Source, NativeID: item.SourceFindingID, CIRepository: item.CIRepository, CITarget: item.CITarget,
		Severity: item.Severity, CanonicalKey: item.CanonicalKey}
	// Legacy score history is grouped by repository and advisory, not by
	// finding. A new evaluation is a reason to review, never evidence of
	// approval. Never join risk_deadlines by CVE or profile alone.
	if item.Source == "dependabot" && strings.HasPrefix(item.VulnerabilityID, "CVE-") {
		err = tx.QueryRowContext(ctx, `SELECT coalesce(max(id),0) FROM score_history
			WHERE repo=? COLLATE NOCASE AND advisory_key=?`, target.Resource, "cve:"+item.VulnerabilityID).Scan(&target.RiskRevision)
		if err != nil {
			return target, "", fmt.Errorf("read exception risk revision: %w", err)
		}
	}
	return target, item.ObservationID, nil
}

type exceptionCase struct {
	Investigation
	assets         []string
	asset          string
	periodRevision int
	policy         *webauth.Policy
}

func (c exceptionCase) reviewerActive(actor string) bool {
	for _, asset := range c.assets {
		if !c.policy.RetainsExceptionReview(actor, "asset:"+asset) {
			return false
		}
	}
	return len(c.assets) > 0
}

func readExceptionCase(ctx context.Context, tx *sql.Tx, caseID, id string) (exceptionCase, error) {
	var c exceptionCase
	heads, err := readSecurityPageItems[Investigation](ctx, tx, `SELECT body_json FROM investigation_revisions
		WHERE case_id=? ORDER BY revision DESC LIMIT 1`, caseID)
	if err != nil {
		return c, fmt.Errorf("read exception case: %w", err)
	}
	if len(heads) != 1 || heads[0].ID != caseID {
		return c, findingtriage.ErrException
	}
	c.Investigation = heads[0]
	// History includes the original case note. Retain every initial asset
	// in the authorization boundary even after a member is detached.
	rows, err := tx.QueryContext(ctx, `SELECT original.value,m.asset_id
		FROM investigation_revisions r JOIN json_each(r.body_json,'$.findings') original
		LEFT JOIN investigation_members m ON m.case_id=r.case_id AND m.finding_id=original.value
		  AND m.asset_id=(SELECT asset_id FROM findings WHERE id=original.value)
		WHERE r.case_id=? AND r.revision=1`, caseID)
	if err != nil {
		return c, fmt.Errorf("read exception membership: %w", err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var member, asset string
		if err := rows.Scan(&member, &asset); err != nil {
			return c, fmt.Errorf("read exception asset: %w", err)
		}
		c.assets = append(c.assets, asset)
		if member == id {
			c.asset = asset
		}
	}
	if err := rows.Err(); err != nil {
		return c, fmt.Errorf("iterate exception assets: %w", err)
	}
	if c.asset == "" || len(c.assets) > 30 {
		return c, findingtriage.ErrException
	}
	// Never revive the approval when a note is re-created at the same instant.
	err = tx.QueryRowContext(ctx, `SELECT coalesce(max(revision),0) FROM investigation_revisions
		WHERE case_id=? AND json_extract(body_json,'$.action')='exception'
		  AND json_extract(body_json,'$.target')=?`, caseID, id).Scan(&c.periodRevision)
	if err != nil {
		return c, fmt.Errorf("read exception period: %w", err)
	}
	return c, nil
}

func (c exceptionCase) period(id string, at time.Time) string {
	note, ok := c.Exceptions[id]
	if !ok || !slices.Contains(c.Findings, id) || c.periodRevision == 0 {
		return "missing"
	}
	return note.State(at)
}

// Derive effective status on every read and use. Never mutate historical
// decisions, source status, local triage, deadlines or notification state.
func exceptionState(ctx context.Context, tx *sql.Tx, c exceptionCase, r ExceptionReview, at time.Time) (string, string, error) {
	switch {
	case r.Revision == 0 || c.ID != r.CaseID:
		return "none", "", nil
	case r.Action == "revoke":
		return "revoked", "revoked", nil
	case r.Action == "reject":
		return "rejected", "rejected", nil
	case at.Before(c.At) || at.Before(r.At):
		return "review_required", "clock_changed", nil
	case !at.Before(r.Period.Until):
		return "expired", "expired", nil
	case c.periodRevision != r.PeriodRevision:
		return "review_required", "period_replaced", nil
	case c.period(r.FindingID, at) == "revoked":
		return "revoked", "revoked", nil
	case c.Status == "closed" || c.period(r.FindingID, at) != "in_period" || c.asset != r.Target.AssetID ||
		(r.Action == "request" && c.Revision != r.CaseRevision):
		return "review_required", "case_changed", nil
	}
	var cause string
	err := tx.QueryRowContext(ctx, `SELECT cause FROM exception_changes WHERE decision_id=?`, r.DecisionID).Scan(&cause)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return "", "", fmt.Errorf("read exception change: %w", err)
	}
	target, _, err := exceptionTarget(ctx, tx, r.FindingID, at)
	if errors.Is(err, findingtriage.ErrException) {
		return "review_required", "source_unconfirmed", nil
	}
	if err != nil {
		return "", "", err
	}
	switch {
	case cause == "resolved":
		return "review_required", "reopened", nil
	case cause != "":
		return "review_required", cause, nil
	case target.RiskRevision != r.Target.RiskRevision:
		return "review_required", "risk_changed", nil
	case target != r.Target:
		return "review_required", "target_changed", nil
	case r.Action == "request":
		return "pending", "", nil
	case r.Action == "approve" && !c.reviewerActive(r.Actor):
		return "review_required", "reviewer_changed", nil
	case r.Action == "approve":
		return "approved", "", nil
	default:
		return "", "", findingtriage.ErrException
	}
}

func reviewedException(ctx context.Context, tx *sql.Tx, a FindingTriageAccess, in *findingtriage.Input) (findingtriage.ApprovedException, error) {
	var none findingtriage.ApprovedException
	id, findingID, scope := in.Command.ExceptionID, in.Current.FindingID, in.Current.Scope
	r, err := exceptionHead(ctx, tx, findingID)
	if err != nil {
		return none, err
	}
	if r.Action != "approve" || r.DecisionID != id || scope != "asset:"+r.Target.AssetID {
		return none, findingtriage.ErrException
	}
	c, err := readExceptionCase(ctx, tx, r.CaseID, findingID)
	if err != nil {
		return none, err
	}
	c.policy = in.Policy
	state, _, err := exceptionState(ctx, tx, c, r, in.Now)
	if err != nil {
		return none, err
	}
	if state != "approved" {
		return none, findingtriage.ErrException
	}
	// Sample policy and time after all SQLite reads, including on the final
	// pre-commit pass. The caller still runs Plan against this same snapshot.
	in.Policy, in.Now, err = a.Recheck(scope)
	if err != nil {
		return none, fmt.Errorf("recheck reviewed exception: %w", err)
	}
	c.policy = in.Policy
	if !c.reviewerActive(r.Actor) {
		return none, findingtriage.ErrException
	}
	return findingtriage.ApprovedException{ID: id, FindingID: findingID, Scope: scope, EffectiveAt: r.At, ExpiresAt: r.Period.Until}, nil
}
