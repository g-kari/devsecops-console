// Package findingtriage plans detached local Finding triage transitions. It
// cannot authenticate requests, persist decisions, or change source state.
package findingtriage

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/g-kari/dependabot-alert-notice/internal/model"
	"github.com/g-kari/dependabot-alert-notice/internal/webauth"
)

// Snapshot contains only local state from a trusted storage read. The exact
// Scope comes from the Finding's persisted Asset, never from request input.
// Revision zero denotes a new Finding before its first local decision.
type Snapshot struct {
	FindingID   string
	Scope       string
	Status      model.TriageStatus
	Owner       string
	Revision    uint64
	UpdatedAt   time.Time
	ExceptionID string
}

// Command is the requested local change; its ID is a workspace-unique
// idempotency key. There is no client-provided actor, scope or source state.
type Command struct {
	ID               string
	FindingID        string
	ExpectedRevision uint64
	To               model.TriageStatus
	Owner            string
	Reason           string
	EvidenceRef      string
	ExceptionID      string
}

// ApprovedException is trusted evidence of a separate risk approval. A caller
// may provide it only after resolving the exact Finding and scope against the
// authoritative exception store; the requested ID itself is not an approval.
type ApprovedException struct {
	ID          string
	FindingID   string
	Scope       string
	EffectiveAt time.Time
	ExpiresAt   time.Time
	Revoked     bool
}

// ReceiptLookup distinguishes a trusted exact-key read with no result from a
// read failure or unknown write outcome. Missing evidence must not cause a retry.
type ReceiptLookup struct {
	Complete bool
	Receipt  *Receipt
}

// Receipt records an idempotency binding, not the reason or credentials. It is
// proof of an applied decision only if supplied from successful commit readback.
type Receipt struct {
	CommandID   string
	Fingerprint [sha256.Size]byte
	NewRevision uint64
	Status      model.TriageStatus
	AppliedAt   time.Time
}

// Audit is a proposed immutable local history entry. It is not permission to
// perform or approve external work.
type Audit struct {
	FindingID   string
	Actor       string
	Issuer      string
	Owner       string
	Reason      string
	EvidenceRef string
	At          time.Time
	From        model.TriageStatus
	To          model.TriageStatus
	OldRevision uint64
	NewRevision uint64
	ExceptionID string
}

// Input combines the local proposal with read-only trusted state. Principal
// must be injected by an already verified server-side authenticator, and Policy
// must be the current local authorization snapshot. Never decode either from a
// submitted command, header, token claim, or client JSON.
type Input struct {
	Current   Snapshot
	Command   Command
	Principal webauth.SessionSnapshot
	Policy    *webauth.Policy
	Prior     ReceiptLookup
	Exception *ApprovedException
	Now       time.Time
}

// Change is a detached write candidate. The store transaction must revalidate
// authorization/exception freshness, compare the revision and commit the local
// state, audit and unique receipt atomically; none is performed by Plan.
type Change struct {
	Before  Snapshot
	After   Snapshot
	Audit   Audit
	Receipt Receipt
}

// Decision contains either a proposed change or an existing receipt. A replay
// never proposes a new state change, event or receipt.
type Decision struct {
	Change *Change
	Replay *Receipt
}

var (
	ErrUnauthorized        = errors.New("local triage not authorized")
	ErrInvalidCommand      = errors.New("invalid local triage command")
	ErrInvalidSnapshot     = errors.New("invalid local triage snapshot")
	ErrReceiptUnavailable  = errors.New("local triage receipt not confirmed")
	ErrIdempotencyConflict = errors.New("local triage command key conflict")
	ErrStaleRevision       = errors.New("local triage revision conflict")
	ErrTransition          = errors.New("local triage transition not allowed")
	ErrException           = errors.New("active matching risk exception not confirmed")
)

var safeKey = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$`)

// Plan evaluates one local triage command with explicit time, authorization and
// revision. It requires an exact-key receipt lookup before any new change and
// scopes replays to the exact original command, actor and target.
func Plan(input Input) (Decision, error) {
	current, command, now := input.Current, input.Command, input.Now.UTC()
	if !validTime(now) || !input.Policy.Allows(input.Principal, current.Scope, webauth.Triage, now) {
		return Decision{}, ErrUnauthorized
	}
	if !validSnapshot(current, now) {
		return Decision{}, ErrInvalidSnapshot
	}
	if !validCommand(command, current) {
		return Decision{}, ErrInvalidCommand
	}
	if !input.Prior.Complete {
		return Decision{}, ErrReceiptUnavailable
	}
	fingerprint, err := commandFingerprint(input)
	if err != nil {
		return Decision{}, fmt.Errorf("plan local triage: %w", err)
	}
	if receipt := input.Prior.Receipt; receipt != nil {
		if receipt.CommandID != command.ID {
			return Decision{}, ErrReceiptUnavailable
		}
		if receipt.Fingerprint != fingerprint {
			return Decision{}, ErrIdempotencyConflict
		}
		if !validReplay(*receipt, command, current, now) {
			return Decision{}, ErrReceiptUnavailable
		}
		return Decision{Replay: new(*receipt)}, nil
	}
	if command.ExpectedRevision != current.Revision || current.Revision == math.MaxUint64 {
		return Decision{}, ErrStaleRevision
	}
	if !allowedTransition(current.Status, command.To) {
		return Decision{}, ErrTransition
	}
	if command.To == model.TriageStatusRiskAccepted && !activeException(input.Exception, command, current, now) {
		return Decision{}, ErrException
	}
	after := current
	after.Owner = command.Owner
	after.Status, after.Revision, after.UpdatedAt, after.ExceptionID = command.To, current.Revision+1, now, command.ExceptionID
	return Decision{Change: &Change{
		Before: current, After: after,
		Audit: Audit{FindingID: current.FindingID, Actor: input.Principal.Subject, Issuer: input.Principal.Issuer,
			Owner: command.Owner, Reason: command.Reason, EvidenceRef: command.EvidenceRef,
			At: now, From: current.Status, To: after.Status, OldRevision: current.Revision, NewRevision: after.Revision, ExceptionID: command.ExceptionID},
		Receipt: Receipt{CommandID: command.ID, Fingerprint: fingerprint, NewRevision: after.Revision, Status: after.Status, AppliedAt: now},
	}}, nil
}

func validSnapshot(state Snapshot, now time.Time) bool {
	if !safeKey.MatchString(state.FindingID) || !validStatus(state.Status) {
		return false
	}
	if state.Revision == 0 {
		return state.UpdatedAt.IsZero() && state.Status == model.TriageStatusNew && state.ExceptionID == "" && state.Owner == ""
	}
	return validOwner(state.Owner) && validTime(state.UpdatedAt.UTC()) && !state.UpdatedAt.After(now) && state.Status != model.TriageStatusNew &&
		((state.Status == model.TriageStatusRiskAccepted && safeKey.MatchString(state.ExceptionID)) || (state.Status != model.TriageStatusRiskAccepted && state.ExceptionID == ""))
}

func validCommand(command Command, current Snapshot) bool {
	if !safeKey.MatchString(command.ID) || command.FindingID != current.FindingID || !validStatus(command.To) ||
		!validOwner(command.Owner) || !validReason(command.Reason) {
		return false
	}
	switch command.To {
	case model.TriageStatusClosed:
		return safeKey.MatchString(command.EvidenceRef) && command.ExceptionID == ""
	case model.TriageStatusRiskAccepted:
		return safeKey.MatchString(command.ExceptionID) && command.EvidenceRef == ""
	default:
		return command.ExceptionID == "" && command.EvidenceRef == ""
	}
}

func validOwner(owner string) bool {
	return len(owner) <= 512 && validReason(owner)
}

func validReason(reason string) bool {
	return reason != "" && len(reason) <= 1024 && utf8.ValidString(reason) && reason == strings.TrimSpace(reason) &&
		!strings.ContainsFunc(reason, func(r rune) bool { return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) })
}

func validTime(at time.Time) bool {
	return !at.IsZero() && at.Year() >= 1 && at.Year() <= 9999
}

func validStatus(status model.TriageStatus) bool {
	switch status {
	case model.TriageStatusNew, model.TriageStatusTriaged, model.TriageStatusInProgress, model.TriageStatusRiskAccepted, model.TriageStatusClosed:
		return true
	}
	return false
}

func allowedTransition(from, to model.TriageStatus) bool {
	switch from {
	case model.TriageStatusNew, model.TriageStatusRiskAccepted, model.TriageStatusClosed:
		return to == model.TriageStatusTriaged
	case model.TriageStatusTriaged:
		return to == model.TriageStatusInProgress || to == model.TriageStatusRiskAccepted || to == model.TriageStatusClosed
	case model.TriageStatusInProgress:
		return to == model.TriageStatusTriaged || to == model.TriageStatusRiskAccepted || to == model.TriageStatusClosed
	}
	return false
}

func activeException(e *ApprovedException, command Command, current Snapshot, now time.Time) bool {
	return e != nil && !e.Revoked && e.ID == command.ExceptionID && e.FindingID == current.FindingID && e.Scope == current.Scope &&
		validTime(e.EffectiveAt.UTC()) && validTime(e.ExpiresAt.UTC()) && !now.Before(e.EffectiveAt) && now.Before(e.ExpiresAt)
}

func validReplay(r Receipt, command Command, current Snapshot, now time.Time) bool {
	return command.ExpectedRevision != math.MaxUint64 && r.NewRevision == command.ExpectedRevision+1 && r.NewRevision <= current.Revision &&
		r.Status == command.To && (r.NewRevision != current.Revision || current.Status == r.Status) &&
		validTime(r.AppliedAt.UTC()) && !r.AppliedAt.After(now) && !r.AppliedAt.After(current.UpdatedAt)
}

func commandFingerprint(input Input) ([sha256.Size]byte, error) {
	// Bind the fingerprint to the exact server-resolved scope, actor and
	// issuer. Do not include the changing clock, session lifetime or row state.
	body, err := json.Marshal(struct {
		Version string
		Issuer  string
		Subject string
		Scope   string
		Command Command
	}{"local-finding-triage/v2", input.Principal.Issuer, input.Principal.Subject, input.Current.Scope, input.Command})
	if err != nil {
		return [sha256.Size]byte{}, fmt.Errorf("encode command binding: %w", err)
	}
	return sha256.Sum256(body), nil
}
