// Package coverage projects configured Dependabot repository scopes against
// retained attempt receipts without asserting that a repository was scanned.
package coverage

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/model"
)

// Inventory is the policy-filtered subset of one available configuration
// snapshot. ExplicitScopes are the original exact owner/repo strings written by
// the collector, not normalized names, and must exclude repositories disallowed
// by the snapshot's monitoring policy. HasOwnerWideScopes is true when any
// configured owner-wide target lacks a known exhaustive repository inventory.
type Inventory struct {
	Revision           uint64
	ExplicitScopes     []string
	HasOwnerWideScopes bool
}

// AttemptHistory holds the retained Dependabot run evidence supplied by the
// caller. A non-nil value must cover all requested exact scopes as of the
// cutoff; an incomplete or failed read must be passed as nil, not as empty.
type AttemptHistory struct {
	Runs []model.IngestRun
}

// InventoryState describes how much configured inventory is known.
type InventoryState string

const (
	InventoryUnavailable    InventoryState = "unavailable"
	InventoryKnownEmpty     InventoryState = "known_empty"
	InventoryExplicitOnly   InventoryState = "explicit_only"
	InventoryOwnerScopeOpen InventoryState = "unresolved_owner_scope"
)

// AttemptState describes only the latest usable retained receipt, not a scan
// result verified against the current configuration or a coverage numerator.
type AttemptState string

const (
	AttemptHistoryUnavailable AttemptState = "history_unavailable"
	AttemptAmbiguousScope     AttemptState = "ambiguous_scope"
	AttemptNotRecorded        AttemptState = "no_recorded_scan"
	AttemptRecordedFuture     AttemptState = "recorded_future"
	AttemptRecordedFull       AttemptState = "recorded_full"
	AttemptRecordedSuccess    AttemptState = "recorded_success"
	AttemptRecordedPartial    AttemptState = "recorded_partial"
	AttemptRecordedFailure    AttemptState = "recorded_failure"
	AttemptRecordedRunning    AttemptState = "recorded_running"
)

// Projection returns the configured-inventory boundary and explicit rows.
// Legacy receipts do not prove an actual scan: for example, archived explicit
// repositories can have success/full receipts even without an alert fetch.
// VerifiedScannedScopes and CoverageRate therefore remain nil.
type Projection struct {
	AsOf                  time.Time      `json:"as_of"`
	InventoryState        InventoryState `json:"inventory_state"`
	ConfigRevision        *uint64        `json:"config_revision"`
	ConfiguredScopes      *int           `json:"configured_scopes"`
	ExplicitScopes        *int           `json:"explicit_scopes"`
	VerifiedScannedScopes *int           `json:"verified_scanned_scopes"`
	CoverageRate          *float64       `json:"coverage_rate"`
	Repositories          []Repository   `json:"repositories"`
}

// Repository represents one distinct, policy-allowed explicit repository.
// ExactScope is empty when multiple configured spellings make attribution
// ambiguous. Key is normalized only for grouping, not for receipt lookup.
type Repository struct {
	Key           string           `json:"key"`
	ExactScope    string           `json:"exact_scope,omitempty"`
	AttemptState  AttemptState     `json:"attempt_state"`
	LatestAttempt *RecordedAttempt `json:"latest_attempt"`
}

// RecordedAttempt is bounded receipt metadata. Cursor and error payloads are
// deliberately not projected. A successful receipt does not require any findings.
// A future receipt retains its identity and timestamps, but its result and
// coverage cannot describe the repository's state at the cutoff.
type RecordedAttempt struct {
	ID         string     `json:"id"`
	StartedAt  time.Time  `json:"started_at"`
	FinishedAt *time.Time `json:"finished_at"`
	Result     string     `json:"result"`
	Coverage   string     `json:"coverage"`
	Future     bool       `json:"future"`
}

var (
	ownerPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]{0,38}$`)
	repoPattern  = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,100}$`)
	runIDPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
)

// Project joins configured explicit scopes to the newest exact Dependabot
// receipt by start time, matching the connector-status order. It never derives
// inventory from receipts, joins owner-level receipts to repositories, or falls
// back to an older full receipt when a newer receipt exists. A receipt whose
// completion (or start, when not complete) is after asOf remains unknown/future.
func Project(inventory *Inventory, history *AttemptHistory, asOf time.Time) (Projection, error) {
	if !validTime(asOf) {
		return Projection{}, fmt.Errorf("project coverage: invalid as-of time")
	}
	result := Projection{AsOf: asOf.UTC(), InventoryState: InventoryUnavailable, Repositories: []Repository{}}
	if inventory == nil {
		return result, nil
	}

	scopes := make(map[string]string, len(inventory.ExplicitScopes))
	for i, scope := range inventory.ExplicitScopes {
		owner, repo, ok := strings.Cut(scope, "/")
		if !ok || !ownerPattern.MatchString(owner) || !repoPattern.MatchString(repo) || repo == "." || repo == ".." {
			return Projection{}, fmt.Errorf("project coverage: explicit scope %d is not owner/repo", i+1)
		}
		key := strings.ToLower(owner) + "/" + strings.ToLower(repo)
		if prior, exists := scopes[key]; !exists {
			scopes[key] = scope
		} else if prior != scope {
			scopes[key] = "" // Once ambiguous, never attribute a receipt to this row.
		}
	}

	keys := make([]string, 0, len(scopes))
	exact := make(map[string]struct{}, len(scopes))
	for key, scope := range scopes {
		keys = append(keys, key)
		if scope != "" {
			exact[scope] = struct{}{}
		}
	}
	slices.Sort(keys)
	result.ConfigRevision = new(inventory.Revision)
	result.ExplicitScopes = new(len(keys))
	switch {
	case inventory.HasOwnerWideScopes:
		result.InventoryState = InventoryOwnerScopeOpen
	case len(keys) == 0:
		result.InventoryState = InventoryKnownEmpty
		result.ConfiguredScopes = new(0)
	default:
		result.InventoryState = InventoryExplicitOnly
		result.ConfiguredScopes = new(len(keys))
	}

	latest, err := latestAttempts(history, exact)
	if err != nil {
		return Projection{}, fmt.Errorf("project coverage: %w", err)
	}
	for _, key := range keys {
		row := Repository{Key: key, ExactScope: scopes[key]}
		switch run, recorded := latest[row.ExactScope]; {
		case row.ExactScope == "":
			row.AttemptState = AttemptAmbiguousScope
		case history == nil:
			row.AttemptState = AttemptHistoryUnavailable
		case !recorded:
			row.AttemptState = AttemptNotRecorded
		default:
			row.LatestAttempt = recordedAttempt(run, asOf)
			if row.LatestAttempt.Future {
				row.AttemptState = AttemptRecordedFuture
			} else {
				row.AttemptState = receiptState(run)
			}
		}
		result.Repositories = append(result.Repositories, row)
	}
	return result, nil
}

func latestAttempts(history *AttemptHistory, exact map[string]struct{}) (map[string]model.IngestRun, error) {
	if history == nil || len(exact) == 0 {
		return nil, nil
	}
	latest := make(map[string]model.IngestRun, len(exact))
	for _, run := range history.Runs {
		if _, ok := exact[run.Scope]; !ok || run.Connector != "dependabot" {
			continue
		}
		if err := validateRun(run); err != nil {
			return nil, err
		}
		previous, found := latest[run.Scope]
		if !found || run.StartedAt.After(previous.StartedAt) || (run.StartedAt.Equal(previous.StartedAt) && run.ID > previous.ID) {
			latest[run.Scope] = run
		}
	}
	return latest, nil
}

func validateRun(run model.IngestRun) error {
	if !runIDPattern.MatchString(run.ID) || !validTime(run.StartedAt) || (run.FinishedAt != nil && (!validTime(*run.FinishedAt) || run.FinishedAt.Before(run.StartedAt))) {
		return fmt.Errorf("invalid retained receipt identity or timestamps")
	}
	switch run.Coverage {
	case model.IngestCoverageFull, model.IngestCoveragePartial, model.IngestCoverageUnknown:
	default:
		return fmt.Errorf("invalid retained receipt coverage value")
	}
	switch run.Result {
	case model.IngestResultRunning:
		if run.FinishedAt != nil {
			return fmt.Errorf("running retained receipt has a finish time")
		}
	case model.IngestResultSuccess, model.IngestResultPartial, model.IngestResultFailed:
		if run.FinishedAt == nil {
			return fmt.Errorf("completed retained receipt is missing its finish time")
		}
	default:
		return fmt.Errorf("invalid retained receipt result")
	}
	return nil
}

func validTime(at time.Time) bool {
	return !at.IsZero() && at.Year() >= 1 && at.Year() <= 9999 && at.UTC().Year() >= 1 && at.UTC().Year() <= 9999
}

func receiptState(run model.IngestRun) AttemptState {
	switch run.Result {
	case model.IngestResultRunning:
		return AttemptRecordedRunning
	case model.IngestResultPartial:
		return AttemptRecordedPartial
	case model.IngestResultFailed:
		return AttemptRecordedFailure
	default: // validateRun allows only success beyond the cases above.
		if run.Coverage == model.IngestCoverageFull {
			return AttemptRecordedFull
		}
		return AttemptRecordedSuccess
	}
}

func recordedAttempt(run model.IngestRun, asOf time.Time) *RecordedAttempt {
	attempt := &RecordedAttempt{ID: run.ID, StartedAt: run.StartedAt.UTC(), Result: run.Result, Coverage: run.Coverage}
	anchor := attempt.StartedAt
	if run.FinishedAt != nil {
		attempt.FinishedAt = new(run.FinishedAt.UTC())
		anchor = *attempt.FinishedAt
	}
	attempt.Future = anchor.After(asOf)
	if attempt.Future {
		attempt.Result = "unknown"
		attempt.Coverage = model.IngestCoverageUnknown
	}
	return attempt
}
