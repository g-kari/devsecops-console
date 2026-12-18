package notification

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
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

// Queue stores only the current fingerprint and first deadline. A restart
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
	var queuedFingerprint string
	if flush {
		if d.Status == "unknown" {
			return "", "", ErrDeliveryUnknown
		}
		if now.Before(d.RetryAt) {
			return "", "", nil
		}
		due, err := b.due(now, cfg.NotificationInterval)
		if err != nil || len(due) == 0 {
			return "", "", err
		}
		queuedFingerprint = due[0].Fingerprint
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
		before = d.Attempt
	}
	keepConfirmedStatus(before, current)
	text = findingSummary(before, current)
	if text == "" {
		// A temporarily hidden target cannot prove a queued change is gone.
		if len(current) == 0 {
			return "", "", nil
		}
		for key := range before {
			if _, ok := current[key]; !ok {
				return "", "", nil
			}
		}
		if d.Status == "unknown" {
			// Preserve the attempt's identity for equivalent observations
			// such as success and success_zero, without acknowledging it.
			current = before
		} else if !flush {
			return "", "", b.store.CancelFindingBatch(ctx, b.scope)
		}
	}
	body, err := json.Marshal(current)
	if err != nil {
		return "", "", fmt.Errorf("encode finding snapshot: %w", err)
	}
	fingerprint := fmt.Sprintf("%x", sha256.Sum256(body))
	if flush && text == "" {
		// Retire an already persisted empty follow-up only when the entire
		// queued snapshot was visible and matched the recheck.
		if d.Status == "delivered" && fingerprint == queuedFingerprint {
			return "", "", b.store.CancelFindingBatch(ctx, b.scope)
		}
		return "", "", nil
	}
	due := now.Add(cfg.NotificationInterval)
	if d.Status == "unknown" {
		return "", "", b.store.ScheduleFindingUpdate(ctx, b.scope, d.AttemptID, fingerprint, due)
	}
	if err := b.schedule(b.scope, "", "", fingerprint, due); err != nil {
		return "", "", err
	}
	if !flush {
		return "", "", nil
	}
	id, err = b.store.BeginFindingDelivery(ctx, b.scope, fingerprint, current, now)
	return id, text, err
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
