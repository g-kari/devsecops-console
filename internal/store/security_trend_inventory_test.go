package store

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"
)

var inventoryTestStart = time.Date(2026, 12, 9, 1, 0, 0, 0, time.UTC)

func TestQueryTrendInventorySeparatesUnknownFromVerifiedEmpty(t *testing.T) {
	s := New()
	t.Cleanup(func() { _ = s.Close() })
	ctx := context.Background()
	start := inventoryTestStart
	end := start.Add(time.Hour)
	for name, tc := range map[string]struct {
		inventory *TrendScopeInventory
		want      TrendInventoryEvidence
	}{
		"no inventory supplied":                         {nil, TrendInventoryEvidence{}},
		"explicit empty inventory":                      {&TrendScopeInventory{start, end, []TrendScope{}}, TrendInventoryEvidence{InventoryKnown: true}},
		"later inventory cannot explain old window":     {&TrendScopeInventory{start.Add(time.Minute), end.Add(time.Minute), []TrendScope{{"dependabot", "repo-a"}}}, TrendInventoryEvidence{}},
		"expired inventory cannot explain whole window": {&TrendScopeInventory{start, end.Add(-time.Nanosecond), []TrendScope{{"dependabot", "repo-a"}}}, TrendInventoryEvidence{}},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := s.QueryTrendInventory(ctx, tc.inventory, start, end)
			if err != nil || got != tc.want {
				t.Fatalf("got %+v (%v), want %+v", got, err, tc.want)
			}
		})
	}
}

func TestQueryTrendInventoryCountsOnlyUniqueExpectedScopes(t *testing.T) {
	s := New()
	t.Cleanup(func() { _ = s.Close() })
	ctx := context.Background()
	start := inventoryTestStart
	end := start.Add(time.Hour)
	insertTrendCoverageRun(t, s.db, "full", "dependabot", "shared", start, start, "success", "full")
	insertTrendCoverageRun(t, s.db, "full2", "dependabot", "shared", start, start, "success", "full")
	insertTrendCoverageRun(t, s.db, "partial", "trivy", "shared", start, start, "success", "partial")
	insertTrendCoverageRun(t, s.db, "outside", "dependabot", "not-expected", start, start, "success", "full")
	insertTrendCoverageRun(t, s.db, "past", "dependabot", "missing", start.Add(-time.Second), start, "success", "full")
	insertTrendCoverageRun(t, s.db, "mixed-full", "dependabot", "mixed", start, start, "success", "full")
	insertTrendCoverageRun(t, s.db, "mixed-running", "dependabot", "mixed", start, time.Time{}, "running", "unknown")
	for i := 0; i <= maxTrendCoverageRows; i++ {
		insertTrendCoverageRun(t, s.db, fmt.Sprintf("overflow-%d", i), "dependabot", "overflow", start, start, "success", "full")
	}
	inv := TrendScopeInventory{start.Add(-time.Hour), end, []TrendScope{
		{"dependabot", "shared"}, {"trivy", "shared"}, {"dependabot", "missing"}, {"dependabot", "mixed"}, {"dependabot", "overflow"},
	}}
	got, err := s.QueryTrendInventory(ctx, &inv, start, end)
	want := TrendInventoryEvidence{InventoryKnown: true, ExpectedScopes: 5, FullOnlyScopes: 1, MixedScopes: 1, IncompleteOnlyScopes: 1, MissingScopes: 1, TruncatedScopes: 1}
	if err != nil || got != want {
		t.Fatalf("got %+v (%v), want %+v", got, err, want)
	}
}

func TestQueryTrendInventoryRejectsInvalidInputWithoutPartialCounts(t *testing.T) {
	s := New()
	t.Cleanup(func() { _ = s.Close() })
	ctx := context.Background()
	start := inventoryTestStart
	end := start.Add(time.Hour)
	tooMany := make([]TrendScope, maxExpectedTrendScopes+1)
	for i := range tooMany {
		tooMany[i] = TrendScope{"dependabot", fmt.Sprintf("scope-%d", i)}
	}
	for name, scopes := range map[string][]TrendScope{
		"missing list":   nil,
		"duplicate":      {{"dependabot", "a"}, {"dependabot", "a"}},
		"unknown source": {{"unknown", "a"}},
		"padded scope":   {{"dependabot", " a"}},
		"newline":        {{"dependabot", "a\nb"}},
		"too long":       {{"dependabot", strings.Repeat("x", 257)}},
		"too many":       tooMany,
	} {
		t.Run(name, func(t *testing.T) {
			got, err := s.QueryTrendInventory(ctx, &TrendScopeInventory{start, end, scopes}, start, end)
			if err == nil || got != (TrendInventoryEvidence{}) {
				t.Fatalf("invalid inventory returned %+v (%v)", got, err)
			}
		})
	}
	if got, err := s.QueryTrendInventory(ctx, nil, end, start); err == nil || got != (TrendInventoryEvidence{}) {
		t.Fatalf("invalid window returned %+v (%v)", got, err)
	}
	if got, err := s.QueryTrendInventory(ctx, &TrendScopeInventory{end, start, []TrendScope{}}, start, end); err == nil || got != (TrendInventoryEvidence{}) {
		t.Fatalf("invalid snapshot returned %+v (%v)", got, err)
	}
	insertTrendCoverageRun(t, s.db, "good", "dependabot", "a", start, start, "success", "full")
	insertTrendCoverageRun(t, s.db, "bad", "dependabot", "b", start, start.Add(-time.Nanosecond), "success", "full")
	inv := TrendScopeInventory{start, end, []TrendScope{{"dependabot", "a"}, {"dependabot", "b"}}}
	if got, err := s.QueryTrendInventory(ctx, &inv, start, end); err == nil || got != (TrendInventoryEvidence{}) {
		t.Fatalf("corrupt second scope returned %+v (%v)", got, err)
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if got, err := s.QueryTrendInventory(cancelled, &inv, start, end); err == nil || got != (TrendInventoryEvidence{}) {
		t.Fatalf("cancelled read returned %+v (%v)", got, err)
	}
}
