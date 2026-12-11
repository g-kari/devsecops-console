package store

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"time"
)

// DependabotTrendWindow is one independently verified interval in which the
// same effective Dependabot request was configured. Receipts cannot establish
// this interval. A restart with unverified configuration history is a gap.
type DependabotTrendWindow struct {
	Scope       string
	Fingerprint [sha256.Size]byte
	ValidFrom   time.Time
	ValidUntil  time.Time
}

// DependabotTrendEvidence reports retained receipts from one verified window.
// Matching only counts receipts with the exact expected request fingerprint.
// Unstamped and different-setting receipts are evidence, not matching runs.
// Truncation zeroes all counts. No state proves uninterrupted collection.
type DependabotTrendEvidence struct {
	WindowKnown             bool
	Matching                TrendCoverageEvidence
	UnattributedReceipts    int
	DifferentConfigReceipts int
}

// QueryDependabotTrendCoverage reads request-attributed receipt metadata.
// A missing or noncovering interval returns an unknown window; callers must
// not manufacture one from receipts or current configuration.
func (s *Store) QueryDependabotTrendCoverage(ctx context.Context, window *DependabotTrendWindow, start, end time.Time) (DependabotTrendEvidence, error) {
	start, end = start.UTC(), end.UTC()
	if !validTrendWindow(start, end) {
		return DependabotTrendEvidence{}, fmt.Errorf("Dependabot収集記録の照合には31日以内の有効な期間が必要")
	}
	if err := ctx.Err(); err != nil {
		return DependabotTrendEvidence{}, fmt.Errorf("収集記録（Dependabot）の照合を中断: %w", err)
	}
	if window == nil {
		return DependabotTrendEvidence{}, nil
	}
	from, until := window.ValidFrom.UTC(), window.ValidUntil.UTC()
	if !securityTime(from) || !securityTime(until) || !from.Before(until) ||
		!validTrendScope("dependabot", window.Scope) || window.Fingerprint == ([sha256.Size]byte{}) {
		return DependabotTrendEvidence{}, fmt.Errorf("Dependabot収集設定の履歴区間が無効")
	}
	if start.Before(from) || end.After(until) {
		return DependabotTrendEvidence{}, nil
	}

	s.mu.RLock()
	defer s.mu.RUnlock()
	got, err := readTrendReceiptEvidence(ctx, s.db, "dependabot", window.Scope, start, end, hex.EncodeToString(window.Fingerprint[:]))
	if err != nil {
		return DependabotTrendEvidence{}, err
	}
	return DependabotTrendEvidence{
		WindowKnown: true, Matching: got.matching, UnattributedReceipts: got.unattributed,
		DifferentConfigReceipts: got.differentConfig,
	}, nil
}
