package notification

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"strings"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/config"
	"github.com/g-kari/dependabot-alert-notice/internal/policy"
	"github.com/g-kari/dependabot-alert-notice/internal/store"
)

// ErrDeliveryUnknown blocks retries until the exact attempt has been checked.
var ErrDeliveryUnknown = errors.New("finding delivery outcome unknown")

// ErrDeliveryRejected indicates a definite rejection eligible for retry.
var ErrDeliveryRejected = errors.New("finding delivery rejected")

// Delivery deliberately excludes response bodies and provider errors. A lost
// or ambiguous response is the zero value. Only a definite rejection can retry.
type Delivery struct {
	Delivered, Rejected bool
	RetryAfter          time.Duration
}

// FindingBatcher is an opt-in digest for a single synthetic destination.
// No application scheduler, client, or settings file enables this path.
type FindingBatcher struct {
	batchQueue
	guard  *policy.Guard
	grants func() ([]store.NotificationTarget, error)
	now    func() time.Time
}

// NewFindingBatcher binds a destination to its current, authorized target list.
// Callers change grants under guard.LockUpdate just like monitoring settings.
func NewFindingBatcher(s *store.Store, provider, destination string, guard *policy.Guard, grants func() ([]store.NotificationTarget, error)) (*FindingBatcher, error) {
	if s == nil || (provider != "slack" && provider != "discord") || strings.TrimSpace(destination) == "" || guard == nil || grants == nil {
		return nil, errors.New("invalid finding destination")
	}
	scope := "finding:" + store.NotificationGroupKey(provider, destination, "", "")
	return &FindingBatcher{batchQueue: batchQueue{s, scope}, guard: guard, grants: grants, now: time.Now}, nil
}

// Queue stores only each target's fingerprint and first deadline. A restart
// reconstructs the authorized summary from the committed source ledgers.
func (b *FindingBatcher) Queue(ctx context.Context, now time.Time) error {
	return b.guard.WithSnapshot(ctx, func(settings config.Snapshot) error {
		return b.store.WithNotificationLock(func() error {
			_, _, err := b.prepare(ctx, now, &settings.Config, false)
			return err
		})
	})
}

// prepare runs under the short notification lock, never across sender I/O.
// An update during an outstanding delivery can even revert to the old state.
func (b *FindingBatcher) prepare(ctx context.Context, now time.Time, cfg *config.Config, flush bool) (id, text string, err error) {
	d, err := b.store.FindingDelivery(ctx, b.scope)
	if err != nil {
		return "", "", err
	}
	var due []store.NotificationBatch
	if flush {
		if d.Status == "unknown" {
			return "", "", ErrDeliveryUnknown
		}
		if now.Before(d.RetryAt) {
			return "", "", nil
		}
		due, err = b.due(now, cfg.NotificationInterval)
		if err != nil || len(due) == 0 {
			return "", "", err
		}
	}
	grants, err := b.grants()
	if err != nil {
		return "", "", errors.New("finding notification permissions unavailable")
	}
	current, err := b.store.FindingNotificationSnapshot(ctx, now, cfg, grants)
	if err != nil {
		return "", "", fmt.Errorf("refresh finding notification: %w", err)
	}
	// A follow-up window is relative to the in-flight message. Rejection
	// still retries against the last acknowledged snapshot.
	before := d.Delivered
	if d.Status == "unknown" {
		before = maps.Clone(d.Delivered)
		maps.Copy(before, d.Attempt)
	}
	keepConfirmedStatus(before, current)
	if d.LegacyDue != nil {
		if err := b.splitLegacyWindow(ctx, cfg, grants, d, before, current); err != nil {
			return "", "", err
		}
		if flush {
			due, err = b.due(now, cfg.NotificationInterval)
			if err != nil {
				return "", "", err
			}
		}
	}
	if !flush {
		changes, err := findingChanges(before, current)
		if err != nil {
			return "", "", err
		}
		return "", "", b.store.QueueFindingScopes(ctx, b.scope, changes, now.Add(cfg.NotificationInterval), false)
	}
	// Re-check eligibility just before sending. Neither a held deadline nor
	// another target's successful delivery can consume a future window.
	selected := store.NotificationSnapshot{}
	reverted := map[string]string{}
	for _, batch := range due {
		key := strings.TrimPrefix(batch.Key, b.scope+":")
		scope, visible := current[key]
		if !visible {
			continue
		}
		if scopeChanged(before, key, scope) {
			selected[key] = scope
		} else if !scope.Filtered {
			reverted[key] = ""
		}
	}
	if len(reverted) != 0 {
		if err := b.store.QueueFindingScopes(ctx, b.scope, reverted, now, false); err != nil {
			return "", "", err
		}
	}
	text = findingSummary(before, selected)
	if text == "" {
		return "", "", nil
	}
	fingerprint, err := findingFingerprint(selected)
	if err != nil {
		return "", "", err
	}
	id, err = b.store.BeginFindingDelivery(ctx, b.scope, fingerprint, selected, now)
	return id, text, err
}

func findingFingerprint(snapshot store.NotificationSnapshot) (string, error) {
	body, err := json.Marshal(snapshot)
	if err != nil {
		return "", fmt.Errorf("encode finding snapshot: %w", err)
	}
	return fmt.Sprintf("%x", sha256.Sum256(body)), nil
}

func findingChanges(before, current store.NotificationSnapshot) (map[string]string, error) {
	changes := make(map[string]string, len(current))
	for key, scope := range current {
		if scopeChanged(before, key, scope) {
			hash, err := findingFingerprint(store.NotificationSnapshot{key: scope})
			if err != nil {
				return nil, err
			}
			changes[key] = hash
		} else if !scope.Filtered {
			changes[key] = ""
		}
	}
	return changes, nil
}

// The old destination-wide window kept the FIRST deadline but the LAST
// fingerprint. Queue and Flush must verify it before applying live changes.
func (b *FindingBatcher) splitLegacyWindow(ctx context.Context, cfg *config.Config, grants []store.NotificationTarget, d store.FindingDelivery, before, current store.NotificationSnapshot) error {
	due := time.Unix(0, *d.LegacyDue)
	opened := due.Add(-cfg.NotificationInterval)
	checkpoints := []time.Time{opened}
	if d.Status == "delivered" && d.RetryAt.After(opened) {
		// On success retry_at records settlement. It bounds the updates
		// made while the old attempt was outstanding. The first observation
		// remains useful if a later receipt was never queued.
		checkpoints = []time.Time{d.RetryAt, opened}
	}
	for _, at := range checkpoints {
		// Only success vs success_zero may differ from the acknowledged
		// state. Neither checkpoint alone proves the old change was empty.
		candidate, err := b.store.LegacyFindingCoverage(ctx, at, grants, before)
		if err != nil {
			return fmt.Errorf("recover finding window: %w", err)
		}
		hash, err := findingFingerprint(candidate)
		if err != nil {
			return err
		}
		if hash == d.LegacyFingerprint {
			return b.store.QueueFindingScopes(ctx, b.scope, nil, due, true)
		}
	}
	// A real change, changed interval or missing grant may prevent exact
	// replay. Keep the first deadline for changed and unverified targets.
	changes, err := findingChanges(before, current)
	if err != nil {
		return err
	}
	for key := range before {
		if _, visible := changes[key]; !visible {
			changes[key] = d.LegacyFingerprint
		}
	}
	for _, hash := range changes {
		if hash != "" {
			return b.store.QueueFindingScopes(ctx, b.scope, changes, due, true)
		}
	}
	// No target can take ownership yet. An unchanged live view is not
	// evidence about an unrecognized old hash. Leave the reservation intact.
	return nil
}

// Flush rechecks the authorized scope, severity and monitoring settings while
// holding the settings barrier. send receives only a receipt ID and safe text.
func (b *FindingBatcher) Flush(ctx context.Context, now time.Time, send func(context.Context, string, string) Delivery) error {
	if send == nil {
		return errors.New("missing finding sender")
	}
	return b.guard.WithSnapshot(ctx, func(settings config.Snapshot) error {
		var id, text string
		err := b.store.WithNotificationLock(func() error {
			var err error
			id, text, err = b.prepare(ctx, now, &settings.Config, true)
			return err
		})
		if err != nil || id == "" {
			return err
		}
		if ctx.Err() != nil {
			return errors.Join(ctx.Err(), ErrDeliveryUnknown)
		}
		result := send(ctx, id, text)
		if result.Delivered == result.Rejected || result.RetryAfter < 0 {
			return ErrDeliveryUnknown
		}
		// Retry-After starts at receipt of the response, including time
		// spent waiting for the settings barrier and the provider.
		retry := now
		if result.Rejected {
			if received := b.now(); received.After(retry) {
				retry = received
			}
			retry = retry.Add(result.RetryAfter)
		}
		if err := b.store.FinishFindingDelivery(ctx, b.scope, id, result.Delivered, retry); err != nil {
			return errors.Join(ErrDeliveryUnknown, err)
		}
		if result.Rejected {
			return ErrDeliveryRejected
		}
		return nil
	})
}

// PendingAttempt returns the opaque reconciliation ID without any payload.
func (b *FindingBatcher) PendingAttempt(ctx context.Context) (string, error) {
	d, err := b.store.FindingDelivery(ctx, b.scope)
	if err != nil || d.Status != "unknown" {
		return "", err
	}
	return d.AttemptID, nil
}

// Reconcile records a verified outcome. It cannot send, settle another
// destination, replace an acknowledged attempt or skip a newer change.
func (b *FindingBatcher) Reconcile(ctx context.Context, id string, delivered bool, now time.Time) error {
	return b.store.FinishFindingDelivery(ctx, b.scope, id, delivered, now)
}
