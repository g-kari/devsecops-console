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
}

// FindingDelivery returns an unresolved attempt even after process restart.
func (s *Store) FindingDelivery(ctx context.Context, key string) (FindingDelivery, error) {
	var d FindingDelivery
	var body string
	var retry int64
	err := s.db.QueryRowContext(ctx, `SELECT attempt_id,status,retry_at,delivered FROM finding_delivery_receipts WHERE group_key=?`, key).
		Scan(&d.AttemptID, &d.Status, &retry, &body)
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
	return d, nil
}

// CancelFindingBatch retires an empty diff without acknowledging a delivery.
// Only finding batches use the destination scope itself as the group key.
func (s *Store) CancelFindingBatch(ctx context.Context, key string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE notification_batches SET due_at=NULL,fingerprint=sent_fingerprint
 WHERE group_key=? AND scope=group_key AND group_key LIKE 'finding:%'
 AND NOT EXISTS (SELECT 1 FROM finding_delivery_receipts WHERE group_key=? AND status='unknown')`, key, key)
	if err != nil {
		return fmt.Errorf("cancel finding batch: %w", err)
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
	result, err := s.db.ExecContext(ctx, `INSERT INTO finding_delivery_receipts(group_key,attempt_id,status,fingerprint,attempt)
 SELECT group_key,?,'unknown',fingerprint,? FROM notification_batches
 WHERE group_key=? AND scope=group_key AND group_key LIKE 'finding:%' AND fingerprint=? AND due_at IS NOT NULL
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
	return id, nil
}

// FinishFindingDelivery settles only the exact unresolved attempt. The safe
// snapshot and the existing batch deadline advance in the same transaction.
func (s *Store) FinishFindingDelivery(ctx context.Context, key, id string, delivered bool, next, retry time.Time) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin finding receipt: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	status := "rejected"
	if delivered {
		status = "delivered"
	}
	var fingerprint string
	err = tx.QueryRowContext(ctx, `UPDATE finding_delivery_receipts SET
 status=?,retry_at=?,delivered=CASE WHEN ? THEN attempt ELSE delivered END,attempt='{}'
 WHERE group_key=? AND attempt_id=? AND status='unknown' RETURNING fingerprint`, status, retry.UnixNano(), delivered, key, id).Scan(&fingerprint)
	if err != nil {
		return fmt.Errorf("record finding receipt: %w", err)
	}
	if delivered {
		if err := completeNotification(ctx, tx, key, fingerprint, next); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit finding receipt: %w", err)
	}
	return nil
}
