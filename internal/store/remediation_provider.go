package store

import (
	"context"
	"fmt"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/model"
)

// RemediationProvider is a synthetic, target-bound simulator. Lookup and
// Inspect are read-only. Only Execute may simulate a change.
type RemediationProvider interface {
	Execute(context.Context, RemediationKey, RemediationTarget) (RemediationReceipt, error)
	Lookup(context.Context, RemediationKey) (RemediationReceipt, error)
	Inspect(context.Context, RemediationKey) (RemediationCheck, error)
}

// RemediationReceipt identifies the exact simulated change. PR state is
// evidence about the change, never proof of finding resolution.
type RemediationReceipt struct {
	Key                                         RemediationKey
	ID, Result, Repository, Commit, Replacement string
	PRNumber                                    int
	Merged                                      bool
}

func (result RemediationReceipt) definitiveFor(r *RemediationRecord) bool {
	t := r.Preview.Target
	if result.Key != r.Key || !securityUUID(result.ID) || result.Repository != t.Repository ||
		result.Commit != t.Commit || result.Replacement != t.Replacement {
		return false
	}
	return (result.Result == "succeeded" && result.PRNumber > 0) ||
		(result.Result == "failed" && result.PRNumber == 0 && !result.Merged)
}

func (r *RemediationRecord) unsettled() bool {
	return r.State == "executing" || r.State == "unknown"
}

// PullRequestURL reconstructs the reference from an approved repository and
// a positive provider number. No arbitrary remote URL is retained.
func (r RemediationRecord) PullRequestURL() string {
	if r.Receipt.PRNumber <= 0 || r.State != "succeeded" {
		return ""
	}
	return fmt.Sprintf("https://github.com/%s/pull/%d", r.Preview.Target.Repository, r.Receipt.PRNumber)
}

// Execute consumes one exact approval before calling the simulator. Any
// interrupted attempt can only be recovered via Reconcile.
func (w *RemediationWorkflow) Execute(ctx context.Context, a RemediationAccess, key RemediationKey) (RemediationRecord, error) {
	r, err := w.transition(ctx, a, RemediationRecord{Key: key}, "execute", func(r *RemediationRecord, at time.Time) (bool, error) {
		if r.State != "approved" {
			return false, ErrRemediationConflict
		}
		r.State = "executing"
		return true, nil
	})
	if err != nil {
		return RemediationRecord{}, err
	}
	result, providerErr := w.provider.Execute(ctx, key, r.Preview.Target)
	return w.recordReceipt(ctx, a, r, "receipt", result, providerErr)
}

// Reconcile asks only for the original reservation. It never extends a grant,
// retries Execute or treats a missing receipt as a definite failure.
func (w *RemediationWorkflow) Reconcile(ctx context.Context, a RemediationAccess, key RemediationKey) (RemediationRecord, error) {
	r, err := w.transition(ctx, a, RemediationRecord{Key: key}, "reconcile", func(r *RemediationRecord, at time.Time) (bool, error) {
		if !r.unsettled() {
			return false, ErrRemediationConflict
		}
		return false, nil
	})
	if err != nil {
		return RemediationRecord{}, err
	}
	result, providerErr := w.provider.Lookup(ctx, key)
	return w.recordReceipt(ctx, a, r, "reconcile", result, providerErr)
}

func (w *RemediationWorkflow) recordReceipt(ctx context.Context, a RemediationAccess, request RemediationRecord, step string, result RemediationReceipt, providerErr error) (RemediationRecord, error) {
	return w.transition(ctx, a, request, step, func(r *RemediationRecord, at time.Time) (bool, error) {
		// transition binds the key to the immutable preview. An action can
		// reserve execution only once. A concurrent lookup may advance its
		// revision to unknown while the definitive response is in flight.
		if !request.unsettled() || !r.unsettled() || request.Preview.Target != r.Preview.Target || request.Revision > r.Revision {
			return false, ErrRemediationConflict
		}
		definitive := providerErr == nil && result.definitiveFor(r)
		if request.Revision < r.Revision && (r.State != "unknown" || !definitive) {
			return false, ErrRemediationConflict
		}
		// Do not retain provider errors or malformed receipts.
		if !definitive {
			r.State = "unknown"
			return true, nil
		}
		r.State, r.Receipt = result.Result, result
		if r.State == "succeeded" {
			r.SucceededAt, r.Verification = at, "pending"
		}
		return true, nil
	})
}

// RemediationCheck is independent post-change evidence supplied by the
// synthetic scanner. Absence requires a successful complete enumeration.
type RemediationCheck struct {
	Key                                             RemediationKey
	RunID, Source, Scope, SourceFindingID, CITarget string
	AssetID, Environment, Resource, Version         string
	StartedAt, FinishedAt                           time.Time
	Result, Coverage, Observation                   string
}

// Inspect appends fresh evidence without mutating source, case or triage.
// Neither a merge nor an issue transition can create this record.
func (w *RemediationWorkflow) Inspect(ctx context.Context, a RemediationAccess, key RemediationKey) (RemediationRecord, error) {
	request, err := w.transition(ctx, a, RemediationRecord{Key: key}, "inspect", func(r *RemediationRecord, at time.Time) (bool, error) {
		if r.State != "succeeded" {
			return false, ErrRemediationConflict
		}
		return false, nil
	})
	if err != nil {
		return RemediationRecord{}, err
	}
	check, err := w.provider.Inspect(ctx, key)
	if err != nil {
		return RemediationRecord{}, fmt.Errorf("inspect remediation: no evidence available")
	}
	return w.transition(ctx, a, request, "inspect", func(r *RemediationRecord, at time.Time) (bool, error) {
		t := r.Preview.Target
		if r.Revision != request.Revision || check.Key != key || !securityUUID(check.RunID) || check.RunID == r.Preview.RunID ||
			check.Source != t.Source || check.Scope != t.Scope || check.SourceFindingID != t.SourceFindingID || check.CITarget != t.CITarget ||
			check.AssetID != t.AssetID || check.Environment != t.Environment || check.Resource != t.Replacement || check.Version != t.Fixed ||
			!check.StartedAt.After(r.SucceededAt) || !check.StartedAt.After(r.Check.FinishedAt) ||
			check.FinishedAt.Before(check.StartedAt) || check.FinishedAt.After(at) {
			return false, ErrRemediationConflict
		}
		switch check.Result {
		case model.IngestResultSuccess, model.IngestResultPartial, model.IngestResultFailed:
		default:
			return false, ErrRemediationConflict
		}
		switch check.Coverage {
		case model.IngestCoverageFull, model.IngestCoveragePartial, model.IngestCoverageUnknown:
		default:
			return false, ErrRemediationConflict
		}
		r.Verification = "inconclusive"
		switch check.Observation {
		case "resolved", "absent":
			if check.Result == model.IngestResultSuccess && (check.Observation == "resolved" || check.Coverage == model.IngestCoverageFull) {
				r.Verification = "verified"
				r.VerifiedAt = check.FinishedAt
			}
		case "active":
			if check.Result != model.IngestResultFailed {
				r.Verification = "detected"
				if !r.VerifiedAt.IsZero() {
					r.Verification = "recurred"
				}
			}
		case "unknown":
		default:
			return false, ErrRemediationConflict
		}
		r.Check = check
		return true, nil
	})
}
