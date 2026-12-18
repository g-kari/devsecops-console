package enrichmentrefresh

import (
	"context"
	"encoding/hex"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/enrichmentjournal"
	"github.com/g-kari/dependabot-alert-notice/internal/enrichmentrelease"
	"github.com/g-kari/dependabot-alert-notice/internal/store"
)

// reservedRun is the private Repository and PreservationSink for a single
// admitted Call. Only its synchronous Service invocation touches mutable fields.
// Snapshots and competing Calls see the immutable input and manual state only.
// Consume each phase before I/O so a failed return cannot be used a second time.
type reservedRun struct {
	input      ReservedManualRequest
	repository ReservedRepository
	phase      reservedPhase
	root       store.SecurityEnrichmentReservationRequest
	fresh      store.SecurityEnrichmentReservationAcknowledgement
	current    store.SecurityEnrichmentFencedRequest
	payload    []byte
	prepared   *Pending
	receipt    string
}

type reservedPhase int

const (
	reserveOnce reservedPhase = iota
	scanOnce
	appendNext
	applyOnce
	stopped
)

// Preserve stores the initial reservation or a legal next checkpoint. A
// terminal return requires a matching release before the caller can publish.
func (r *reservedRun) Preserve(ctx context.Context, cp PreservationCheckpoint) error {
	if (r.phase != reserveOnce && r.phase != appendNext) || ctx.Err() != nil ||
		cp.OperationID != r.input.OperationID || cp.Request != r.input.Request {
		return ErrPending
	}
	next, err := convertJournalCheckpoint(cp)
	if err != nil {
		return ErrPending
	}
	payload, err := enrichmentjournal.Encode(next)
	if err != nil || ctx.Err() != nil {
		return ErrPending
	}
	if r.phase == reserveOnce && next.Stage == enrichmentjournal.Reserved {
		r.phase = stopped
		r.root = store.SecurityEnrichmentReservationRequest{
			IntentID: r.input.IntentID, ExpectedGeneration: r.input.ExpectedGeneration,
			Reserved:       enrichmentjournal.AppendRequest{Sequence: 1, Checkpoint: next},
			ReservedDigest: adapterDigest(payload),
		}
		// The closed reserved shape has no Prepared pointers or slices.
		ack, err := r.repository.ReserveSecurityEnrichmentOperation(ctx, r.root)
		if err != nil || ctx.Err() != nil || ack.IntentID != r.root.IntentID ||
			ack.Connector != r.input.Request.Connector || ack.Generation != r.root.ExpectedGeneration+1 ||
			ack.Journal.Replay || !exactJournalAck(ack.Journal, r.root.Reserved, r.root.ReservedDigest) {
			return ErrPending
		}
		r.fresh, r.phase = ack, scanOnce
		return nil
	}
	if r.phase != appendNext {
		return ErrPending
	}
	r.phase = stopped
	previous, digest := r.current.Checkpoint, r.current.CheckpointDigest
	if previous.Sequence == 0 {
		previous, digest = r.root.Reserved, r.fresh.Journal.Digest
	}
	if enrichmentjournal.ValidateTransition(&previous.Checkpoint, next) != nil {
		return ErrPending
	}
	r.current = store.SecurityEnrichmentFencedRequest{
		Reservation:      r.root,
		Checkpoint:       enrichmentjournal.AppendRequest{Sequence: previous.Sequence + 1, PreviousDigest: digest, Checkpoint: next},
		CheckpointDigest: adapterDigest(payload),
	}
	r.payload, r.prepared = payload, cloneManualPending(cp.Prepared)
	arg, err := r.argument()
	if err != nil || ctx.Err() != nil {
		return ErrPending
	}
	ack, err := r.repository.AppendSecurityEnrichmentFencedCheckpoint(ctx, arg)
	if err != nil || ctx.Err() != nil || ack != r.expectedAck() {
		return ErrPending
	}
	if next.Stage != enrichmentjournal.Returned {
		r.phase = applyOnce
		return nil
	}
	if next.Progress.Pending {
		return nil
	}
	return r.release(ctx)
}

func (r *reservedRun) expectedAck() store.SecurityEnrichmentFencedAcknowledgement {
	return store.SecurityEnrichmentFencedAcknowledgement{
		OperationID: r.fresh.Journal.OperationID, IntentID: r.fresh.IntentID,
		Connector: r.fresh.Connector, Generation: r.fresh.Generation,
		Sequence: r.current.Checkpoint.Sequence, Digest: r.current.CheckpointDigest,
	}
}

// Decode a new bounded copy for Append and again for Apply. Neither dependency
// can change the retained checkpoint, the next phase or the release candidate.
func (r *reservedRun) argument() (store.SecurityEnrichmentFencedRequest, error) {
	arg := r.current
	copied, err := copyJournalAppend(arg.Checkpoint, r.payload)
	if err != nil {
		return store.SecurityEnrichmentFencedRequest{}, ErrPending
	}
	arg.Checkpoint = copied
	return arg, nil
}

// QuerySecurityEnrichmentRefreshTargets scans the reserved page once.
func (r *reservedRun) QuerySecurityEnrichmentRefreshTargets(ctx context.Context, after string, limit int) (store.SecurityEnrichmentRefreshTargetPage, error) {
	if r.phase != scanOnce || ctx.Err() != nil || after != r.input.Request.After || limit != r.input.Request.Limit {
		return store.SecurityEnrichmentRefreshTargetPage{}, ErrPending
	}
	r.phase = stopped
	page, err := r.repository.QuerySecurityEnrichmentRefreshTargets(ctx, after, limit)
	r.phase = appendNext
	if err != nil || len(page.After) > 128 || len(page.Targets) > limit ||
		!boundedSourceAttempt(store.SecurityEnrichmentRefreshAttempt{Targets: page.Targets}) {
		return store.SecurityEnrichmentRefreshTargetPage{}, errUnavailable
	}
	// The clock and UUID callbacks run between page validation and Begin. Own
	// the bounded manifest before either callback can mutate a retained page.
	page.After = strings.Clone(page.After)
	page.Targets = slices.Clone(page.Targets)
	for i := range page.Targets {
		t := &page.Targets[i]
		t.FindingID, t.CVEID, t.Revision = strings.Clone(t.FindingID), strings.Clone(t.CVEID), strings.Clone(t.Revision)
	}
	return page, nil
}

func (r *reservedRun) apply(ctx context.Context, stage enrichmentjournal.Stage, work *Pending, want string) error {
	if r.phase != applyOnce {
		return ErrPending
	}
	r.phase = stopped
	if r.current.Checkpoint.Checkpoint.Stage != stage || !boundedSourcePending(work) || !sameSourcePending(work, r.prepared) {
		return ErrPending
	}
	arg, err := r.argument()
	if err != nil || ctx.Err() != nil {
		return ErrPending
	}
	proof, err := r.repository.ApplySecurityEnrichmentFencedRefresh(ctx, arg)
	if err != nil || ctx.Err() != nil || proof.State != "matched" || proof.Acknowledgement != r.expectedAck() ||
		proof.HeadSequence != r.current.Checkpoint.Sequence || proof.HeadDigest != r.current.CheckpointDigest ||
		proof.Business.State != want || !reservedReceipt(want, proof.Business.Receipt) {
		return ErrPending
	}
	r.receipt, r.phase = strings.Clone(proof.Business.Receipt), appendNext
	return nil
}

// Reject malformed proof before appending a successful terminal checkpoint.
// Release independently proves and binds the exact receipt from Store.
func reservedReceipt(state, receipt string) bool {
	if state != "success" {
		return receipt == ""
	}
	digest, ok := strings.CutPrefix(receipt, "refresh-success-v1:sha256:")
	if !ok || len(digest) != 64 || strings.ToLower(digest) != digest {
		return false
	}
	_, err := hex.DecodeString(digest)
	return err == nil
}

// BeginSecurityEnrichmentRefresh requires a fresh running proof before fetch.
func (r *reservedRun) BeginSecurityEnrichmentRefresh(ctx context.Context, a store.SecurityEnrichmentRefreshAttempt) (bool, error) {
	return false, r.apply(ctx, enrichmentjournal.Begin, &Pending{Attempt: a}, "running")
}

// FailSecurityEnrichmentRefresh applies the retained failure and finish time.
func (r *reservedRun) FailSecurityEnrichmentRefresh(ctx context.Context, a store.SecurityEnrichmentRefreshAttempt, code string, at time.Time) (bool, error) {
	f := &store.SecurityEnrichmentRefreshFailure{Code: code, FinishedAt: at}
	return false, r.apply(ctx, enrichmentjournal.Fail, &Pending{Attempt: a, ExpectedFailure: f}, "failed")
}

// CompleteSecurityEnrichmentRefresh requires a fresh proof of the full completion.
func (r *reservedRun) CompleteSecurityEnrichmentRefresh(ctx context.Context, c store.SecurityEnrichmentRefreshCompletion) (store.SecurityEnrichmentImportResult, error) {
	if err := r.apply(ctx, enrichmentjournal.Complete, &Pending{Attempt: c.Attempt, Completion: &c}, "success"); err != nil {
		return store.SecurityEnrichmentImportResult{}, err
	}
	return store.SecurityEnrichmentImportResult{Entries: len(c.Feed.Entries)}, nil
}

// ReadSecurityEnrichmentRefreshAttempt stops the Service's readback path.
// A read cannot replace the lost fresh acknowledgement in this mode.
func (*reservedRun) ReadSecurityEnrichmentRefreshAttempt(context.Context, store.SecurityEnrichmentRefreshAttempt, *store.SecurityEnrichmentRefreshFailure) (store.SecurityEnrichmentRefreshState, error) {
	return store.SecurityEnrichmentRefreshState{State: "unknown"}, ErrPending
}

// ReconcileSecurityEnrichmentRefresh leaves uncertain completion pending.
func (*reservedRun) ReconcileSecurityEnrichmentRefresh(context.Context, store.SecurityEnrichmentRefreshCompletion) (store.SecurityEnrichmentRefreshState, error) {
	return store.SecurityEnrichmentRefreshState{State: "unknown"}, ErrPending
}

func (r *reservedRun) release(ctx context.Context) error {
	// InspectTerminal supplies a detached argument. Store verifies the entire
	// history and business evidence in the certificate/active-ID transaction.
	candidate, err := enrichmentrelease.InspectTerminal(enrichmentrelease.ReleaseRequest{
		Reservation: enrichmentrelease.ReservationRequest{
			IntentID: r.root.IntentID, ExpectedGeneration: r.root.ExpectedGeneration,
			Reserved: r.root.Reserved, ReservedDigest: r.root.ReservedDigest,
		},
		Terminal: r.current.Checkpoint, TerminalDigest: r.current.CheckpointDigest,
	})
	if err != nil || ctx.Err() != nil {
		return ErrPending
	}
	want := enrichmentrelease.Certificate{
		Version: enrichmentrelease.CertificateVersion, OperationID: r.input.OperationID,
		IntentID: r.fresh.IntentID, Connector: r.fresh.Connector, Generation: r.fresh.Generation,
		ReservedDigest: r.root.ReservedDigest, TerminalSequence: r.current.Checkpoint.Sequence,
		TerminalPreviousDigest: r.current.Checkpoint.PreviousDigest, TerminalDigest: r.current.CheckpointDigest,
		Kind: candidate.Kind, Receipt: r.receipt,
	}
	if candidate.RunID != "" {
		want.RunID = &candidate.RunID
	}
	encoded, err := enrichmentrelease.EncodeCertificate(want)
	if err != nil || ctx.Err() != nil {
		return ErrPending
	}
	ack, err := r.repository.ReleaseSecurityEnrichmentOperation(ctx, candidate.Request)
	if err != nil || ctx.Err() != nil || ack.CertificateDigest != adapterDigest(encoded) || !reflect.DeepEqual(ack.Certificate, want) {
		return ErrPending
	}
	return nil
}
