package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// A single outstanding attempt per destination. Keep the last delivered
// comparison point until the next delivery has been positively acknowledged.
const findingDeliverySchema = `CREATE TABLE IF NOT EXISTS finding_delivery_receipts (
 group_key TEXT PRIMARY KEY REFERENCES notification_batches(group_key),
 attempt_id TEXT NOT NULL UNIQUE,
 status TEXT NOT NULL CHECK(status IN ('unknown','delivered','rejected')),
 retry_at INTEGER NOT NULL DEFAULT 0,
 fingerprint TEXT NOT NULL,
 attempt TEXT NOT NULL CHECK(json_valid(attempt)),
 delivered TEXT NOT NULL DEFAULT '{}' CHECK(json_valid(delivered))
)`

// FindingDelivery is the latest attempt and last acknowledged comparison point.
type FindingDelivery struct {
	AttemptID, Status string
	RetryAt           time.Time
	Delivered         NotificationSnapshot
	Attempt           NotificationSnapshot
	LegacyDue         *int64
	LegacyFingerprint string
}

// FindingDelivery returns an unresolved attempt even after process restart.
func (s *Store) FindingDelivery(ctx context.Context, key string) (FindingDelivery, error) {
	var d FindingDelivery
	var body, attempt string
	var retry int64
	err := s.db.QueryRowContext(ctx, `SELECT coalesce(r.attempt_id,''),coalesce(r.status,''),coalesce(r.retry_at,0),
 coalesce(r.delivered,'{}'),coalesce(r.attempt,'{}'),b.fingerprint,
 CASE WHEN r.status='unknown' AND b.fingerprint=r.fingerprint THEN NULL ELSE b.due_at END
 FROM notification_batches b LEFT JOIN finding_delivery_receipts r ON r.group_key=b.group_key
 WHERE b.group_key=? AND b.scope=b.group_key`, key).
		Scan(&d.AttemptID, &d.Status, &retry, &body, &attempt, &d.LegacyFingerprint, &d.LegacyDue)
	if errors.Is(err, sql.ErrNoRows) {
		return d, nil
	}
	if err != nil {
		return d, fmt.Errorf("read finding receipt: %w", err)
	}
	d.RetryAt = time.Unix(0, retry)
	if err := json.Unmarshal([]byte(body), &d.Delivered); err != nil {
		return FindingDelivery{}, fmt.Errorf("decode finding receipt: %w", err)
	}
	if d.Status == "unknown" {
		if err := json.Unmarshal([]byte(attempt), &d.Attempt); err != nil {
			return FindingDelivery{}, fmt.Errorf("decode outstanding finding attempt: %w", err)
		}
	}
	return d, nil
}

// QueueFindingScopes updates only explicitly checked targets. A blank digest
// retires a reverted change. The destination row owns the receipt, while each
// target has its own first deadline in the shared notification queue.
func (s *Store) QueueFindingScopes(ctx context.Context, key string, changes map[string]string, due time.Time, migrate bool) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin finding queue: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	for target, fingerprint := range changes {
		if fingerprint == "" {
			if _, err := tx.ExecContext(ctx, `DELETE FROM notification_batches WHERE scope=? AND group_key=?`, key, key+":"+target); err != nil {
				return fmt.Errorf("cancel finding change: %w", err)
			}
			continue
		}
		if err := scheduleNotification(ctx, tx, key, key+":"+target, "", "", fingerprint, due); err != nil {
			return err
		}
	}
	if migrate {
		if _, err := tx.ExecContext(ctx, `UPDATE notification_batches SET due_at=NULL,
 fingerprint=coalesce((SELECT fingerprint FROM finding_delivery_receipts WHERE group_key=?),sent_fingerprint)
 WHERE group_key=? AND scope=group_key AND group_key LIKE 'finding:%'`, key, key); err != nil {
			return fmt.Errorf("retire legacy finding deadline: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit finding queue: %w", err)
	}
	return nil
}

// BeginFindingDelivery persists the reconciliation ID before invoking a sender.
// A missing response or unsuccessful commit therefore cannot trigger a blind retry.
func (s *Store) BeginFindingDelivery(ctx context.Context, key, fingerprint string, snapshot NotificationSnapshot, now time.Time) (string, error) {
	id, err := securityID()
	if err != nil {
		return "", fmt.Errorf("create finding delivery ID: %w", err)
	}
	body, err := json.Marshal(snapshot)
	if err != nil {
		return "", fmt.Errorf("encode finding delivery: %w", err)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", fmt.Errorf("begin finding reservation: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `INSERT INTO notification_batches(scope,group_key,owner,repo,fingerprint)
 VALUES(?,?,'','',?) ON CONFLICT(group_key) DO UPDATE SET fingerprint=excluded.fingerprint
 WHERE scope=group_key AND due_at IS NULL`, key, key, fingerprint); err != nil {
		return "", fmt.Errorf("prepare finding receipt: %w", err)
	}
	result, err := tx.ExecContext(ctx, `INSERT INTO finding_delivery_receipts(group_key,attempt_id,status,fingerprint,attempt)
 SELECT group_key,?,'unknown',fingerprint,? FROM notification_batches
 WHERE group_key=? AND scope=group_key AND group_key LIKE 'finding:%' AND fingerprint=? AND due_at IS NULL
 ON CONFLICT(group_key) DO UPDATE SET attempt_id=excluded.attempt_id,status='unknown',retry_at=0,
 fingerprint=excluded.fingerprint,attempt=excluded.attempt
 WHERE status<>'unknown' AND retry_at<=?`, id, string(body), key, fingerprint, now.UnixNano())
	if err != nil {
		return "", fmt.Errorf("reserve finding delivery: %w", err)
	}
	if n, err := result.RowsAffected(); err != nil {
		return "", fmt.Errorf("count finding reservations: %w", err)
	} else if n != 1 {
		return "", fmt.Errorf("finding delivery unavailable")
	}
	// The receipt now owns exactly these windows. A concurrent Queue after
	// commit can start a new window even for the same target.
	result, err = tx.ExecContext(ctx, `DELETE FROM notification_batches WHERE scope=? AND due_at IS NOT NULL
 AND group_key IN (SELECT ?||':'||j.key FROM json_each(?) j)`, key, key, string(body))
	if err != nil {
		return "", fmt.Errorf("reserve finding targets: %w", err)
	}
	if n, err := result.RowsAffected(); err != nil {
		return "", fmt.Errorf("count reserved finding targets: %w", err)
	} else if n == 0 || n != int64(len(snapshot)) {
		return "", errors.New("finding target reservation unavailable")
	}
	if err := tx.Commit(); err != nil {
		return "", fmt.Errorf("commit finding reservation: %w", err)
	}
	return id, nil
}

// ScheduleFindingUpdate records the legacy destination-wide follow-up.
// New callers use QueueFindingScopes to track each target's deadline.
func (s *Store) ScheduleFindingUpdate(ctx context.Context, key, id, fingerprint string, due time.Time) error {
	result, err := s.db.ExecContext(ctx, `UPDATE notification_batches AS b SET
 due_at=CASE WHEN ?1=r.fingerprint THEN NULL
             WHEN b.fingerprint=r.fingerprint OR b.due_at IS NULL THEN ?2
             ELSE b.due_at END,
 fingerprint=?1
 FROM finding_delivery_receipts r
 WHERE b.group_key=?3 AND r.group_key=b.group_key AND r.attempt_id=?4 AND r.status='unknown'`,
		fingerprint, due.UnixNano(), key, id)
	if err != nil {
		return fmt.Errorf("schedule finding update: %w", err)
	}
	n, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("count finding updates: %w", err)
	}
	if n != 1 {
		return errors.New("no matching outstanding finding delivery")
	}
	return nil
}

// FinishFindingDelivery settles only the exact unresolved attempt. The safe
// snapshot and the existing batch deadline advance in the same transaction.
func (s *Store) FinishFindingDelivery(ctx context.Context, key, id string, delivered bool, retry time.Time) error {
	// Serialize settlement with reading the attempt and scheduling a change,
	// without holding the lock while the sender is running.
	s.notificationMu.Lock()
	defer s.notificationMu.Unlock()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin finding receipt: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	status := "rejected"
	if delivered {
		status = "delivered"
	} else {
		// Restore only the targets of the rejected message. Other targets
		// (including ones temporarily excluded) retain their own deadlines.
		if _, err := tx.ExecContext(ctx, `INSERT INTO notification_batches(scope,group_key,owner,repo,fingerprint,due_at)
 SELECT r.group_key,r.group_key||':'||j.key,'','',r.fingerprint,?
 FROM finding_delivery_receipts r,json_each(r.attempt) j
 WHERE r.group_key=? AND r.attempt_id=? AND r.status='unknown'
 ON CONFLICT(group_key) DO UPDATE SET due_at=excluded.due_at`, retry.UnixNano(), key, id); err != nil {
			return fmt.Errorf("schedule finding retry: %w", err)
		}
	}
	// The attempt contains only visible, due targets. Overlay them on the
	// acknowledged history without discarding other targets' last confirmation.
	var fingerprint string
	err = tx.QueryRowContext(ctx, `UPDATE finding_delivery_receipts SET
 status=?,retry_at=?,delivered=CASE WHEN ? THEN json_patch(delivered,attempt) ELSE delivered END,attempt='{}'
 WHERE group_key=? AND attempt_id=? AND status='unknown' RETURNING fingerprint`, status, retry.UnixNano(), delivered, key, id).Scan(&fingerprint)
	if err != nil {
		return fmt.Errorf("record finding receipt: %w", err)
	}
	if delivered {
		// An acknowledgement can arrive hours after the first new change.
		// Keep its original due time, including deadlines already passed.
		var next int64
		if err := tx.QueryRowContext(ctx, `SELECT coalesce(due_at,?) FROM notification_batches WHERE group_key=?`, retry.UnixNano(), key).Scan(&next); err != nil {
			return fmt.Errorf("read finding update deadline: %w", err)
		}
		if err := completeNotification(ctx, tx, key, fingerprint, time.Unix(0, next)); err != nil {
			return err
		}
	} else if _, err := tx.ExecContext(ctx, `UPDATE notification_batches SET due_at=NULL WHERE group_key=?`, key); err != nil {
		return fmt.Errorf("retire rejected finding batch: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit finding receipt: %w", err)
	}
	return nil
}
