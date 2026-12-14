package store

import (
	"context"
	"database/sql"
	"fmt"
	"time"
)

const maxExpectedTrendScopes = 32

// TrendScope is the exact connector and collection scope of one expected target.
type TrendScope struct {
	Connector string
	Scope     string
}

// TrendScopeInventory is a caller-verified list valid throughout
// [ValidFrom, ValidUntil). An explicitly empty list differs from a missing list.
// Callers must not build it by enumerating the receipts being measured.
type TrendScopeInventory struct {
	ValidFrom  time.Time
	ValidUntil time.Time
	Scopes     []TrendScope
}

// TrendInventoryEvidence counts expected scopes once each, never detected
// findings or scheduled runs. A full receipt is not proof that the scope was
// collected continuously. When InventoryKnown is false, no denominator or
// result counts are available. Truncated scopes are not full or missing.
type TrendInventoryEvidence struct {
	InventoryKnown       bool
	ExpectedScopes       int
	FullOnlyScopes       int
	MixedScopes          int
	IncompleteOnlyScopes int
	MissingScopes        int
	TruncatedScopes      int
}

// QueryTrendInventory observes receipt metadata for supplied expected scopes
// in one read-only SQLite snapshot. A missing or noncovering inventory leaves
// the denominator unknown; the database does not infer expected targets.
func (s *Store) QueryTrendInventory(ctx context.Context, inventory *TrendScopeInventory, start, end time.Time) (TrendInventoryEvidence, error) {
	start, end = start.UTC(), end.UTC()
	if !validTrendWindow(start, end) {
		return TrendInventoryEvidence{}, fmt.Errorf("収集範囲の確認には31日以内の有効な期間が必要")
	}
	if err := ctx.Err(); err != nil {
		return TrendInventoryEvidence{}, fmt.Errorf("収集範囲の確認を中断: %w", err)
	}
	if inventory == nil {
		return TrendInventoryEvidence{}, nil
	}
	from, until := inventory.ValidFrom.UTC(), inventory.ValidUntil.UTC()
	if !securityTime(from) || !securityTime(until) || !from.Before(until) ||
		inventory.Scopes == nil || len(inventory.Scopes) > maxExpectedTrendScopes {
		return TrendInventoryEvidence{}, fmt.Errorf("収集範囲の一覧が無効")
	}
	seen := make(map[TrendScope]struct{}, len(inventory.Scopes))
	for _, target := range inventory.Scopes {
		if _, duplicate := seen[target]; duplicate || !validTrendScope(target.Connector, target.Scope) {
			return TrendInventoryEvidence{}, fmt.Errorf("収集範囲に重複または無効な項目がある")
		}
		seen[target] = struct{}{}
	}
	if start.Before(from) || end.After(until) {
		return TrendInventoryEvidence{}, nil
	}

	result := TrendInventoryEvidence{InventoryKnown: true, ExpectedScopes: len(inventory.Scopes)}
	if len(inventory.Scopes) == 0 {
		return result, nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return TrendInventoryEvidence{}, fmt.Errorf("収集範囲の読取を開始: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	for _, target := range inventory.Scopes {
		evidence, err := readTrendCoverage(ctx, tx, target.Connector, target.Scope, start, end)
		if err != nil {
			return TrendInventoryEvidence{}, fmt.Errorf("収集範囲の記録を照合: %w", err)
		}
		switch evidence.State {
		case TrendCoverageFullReceiptsOnly:
			result.FullOnlyScopes++
		case TrendCoverageMixed:
			result.MixedScopes++
		case TrendCoverageIncompleteOnly:
			result.IncompleteOnlyScopes++
		case TrendCoverageNoEvidence:
			result.MissingScopes++
		case TrendCoverageTruncated:
			result.TruncatedScopes++
		default:
			return TrendInventoryEvidence{}, fmt.Errorf("収集範囲の記録に未知の状態")
		}
	}
	if err := tx.Commit(); err != nil {
		return TrendInventoryEvidence{}, fmt.Errorf("収集範囲の読取を終了: %w", err)
	}
	return result, nil
}
