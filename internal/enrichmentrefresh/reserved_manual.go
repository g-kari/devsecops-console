package enrichmentrefresh

import (
	"context"
	"math"
	"strings"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/enrichmentrelease"
	"github.com/g-kari/dependabot-alert-notice/internal/store"
)

// ReservedRepository supplies one consistent Store for the synthetic pilot.
// The controller has no generic write, read-to-adopt or retry capability.
type ReservedRepository interface {
	ReserveSecurityEnrichmentOperation(context.Context, store.SecurityEnrichmentReservationRequest) (store.SecurityEnrichmentReservationAcknowledgement, error)
	QuerySecurityEnrichmentRefreshTargets(context.Context, string, int) (store.SecurityEnrichmentRefreshTargetPage, error)
	AppendSecurityEnrichmentFencedCheckpoint(context.Context, store.SecurityEnrichmentFencedRequest) (store.SecurityEnrichmentFencedAcknowledgement, error)
	ApplySecurityEnrichmentFencedRefresh(context.Context, store.SecurityEnrichmentFencedRequest) (store.SecurityEnrichmentFencedProof, error)
	ReleaseSecurityEnrichmentOperation(context.Context, enrichmentrelease.ReleaseRequest) (store.SecurityEnrichmentReleaseAcknowledgement, error)
}

// ReservedManualRequest binds a caller-supplied correlation ID and expected idle
// generation to the exact operation and page. Neither ID is a credential.
type ReservedManualRequest struct {
	OperationID        string
	IntentID           string
	ExpectedGeneration int64
	Request            Request
}

// ReservedManualOperation exposes only bounded progress. Private intent,
// checkpoint, receipt, prepared evidence and dependency errors stay internal.
type ReservedManualOperation struct {
	OperationID string
	State       string
	Outcome     string
	Code        string
	RunID       string
	Scanned     int
	Targets     int
	NextAfter   string
	Advance     bool
	Exhausted   bool
}

// ReservedManualController owns one non-evicting 16-record manual registry.
// It deliberately exposes neither the ordinary controller nor its reconciliation
// methods. A fresh instance cannot import another controller's execution grant.
type ReservedManualController struct {
	manual     *ManualController
	repository ReservedRepository
}

// NewReservedManualController explicitly opts into synthetic reserved calls.
// Construction does no I/O. The caller supplies and owns every dependency.
func NewReservedManualController(repository ReservedRepository, fetcher Fetcher, clock func() time.Time, newUUID func() (string, error)) (*ReservedManualController, error) {
	if missing(repository) || missing(fetcher) || clock == nil || newUUID == nil {
		return nil, ErrManualInvalid
	}
	return &ReservedManualController{
		manual: &ManualController{
			service:    Service{Fetcher: fetcher, Clock: clock, NewUUID: newUUID},
			operations: make(map[string]*manualRecord),
		},
		repository: repository,
	}, nil
}

// Call admits a single operation. Only its own fresh reservation return can
// enter the Service. The bool indicates a local snapshot replay, including busy.
func (c *ReservedManualController) Call(ctx context.Context, in ReservedManualRequest) (ReservedManualOperation, bool, error) {
	if c == nil || c.manual == nil || !manualRequestValid(in.OperationID, in.Request) ||
		!uuid(in.IntentID) || in.ExpectedGeneration < 0 || in.ExpectedGeneration == math.MaxInt64 {
		return ReservedManualOperation{}, false, ErrManualInvalid
	}
	// Avoid retaining a large caller buffer behind a small substring.
	in.OperationID, in.IntentID = strings.Clone(in.OperationID), strings.Clone(in.IntentID)
	in.Request.Connector, in.Request.After = strings.Clone(in.Request.Connector), strings.Clone(in.Request.After)
	run := &reservedRun{input: in, repository: c.repository}
	op, cached, err := c.manual.call(ctx, in.OperationID, in.Request, run)
	return reservedProgress(op), cached, err
}

// Snapshot reads in-memory progress only and never promotes pending evidence.
func (c *ReservedManualController) Snapshot(operationID string) (ReservedManualOperation, bool) {
	if c == nil || c.manual == nil {
		return ReservedManualOperation{}, false
	}
	op, ok := c.manual.Snapshot(operationID)
	return reservedProgress(op), ok
}

func reservedProgress(op ManualOperation) ReservedManualOperation {
	r := op.Result
	return ReservedManualOperation{
		OperationID: op.OperationID, State: op.State, Outcome: r.Outcome, Code: r.Code,
		RunID: r.RunID, Scanned: r.Scanned, Targets: r.Targets, NextAfter: r.NextAfter,
		Advance: r.Advance, Exhausted: r.Exhausted && op.State == "resolved",
	}
}
