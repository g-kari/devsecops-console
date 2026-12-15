package store

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestReadConfiguredDependabotAttemptsIncludesScopeBeyondFirstPage(t *testing.T) {
	s := newConnectorStatusStore(t)
	ctx := context.Background()
	at := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	older := at.Add(-time.Minute)
	newer := older.Add(time.Nanosecond)
	scopes := make([]string, 120)
	for i := range scopes {
		scopes[i] = fmt.Sprintf("o/r%03d", i)
		insertConnectorStatusRun(t, s, i+1, "dependabot", scopes[i], "success", "full", older, &older)
	}
	id := insertConnectorStatusRun(t, s, 121, "dependabot", "o/r119", "failed", "unknown", newer, &newer)
	insertConnectorStatusRun(t, s, 122, "trivy", "o/r119", "success", "full", at, &at)
	insertConnectorStatusRun(t, s, 123, "dependabot", "o", "success", "full", at, &at)
	insertConnectorStatusRun(t, s, 124, "dependabot", "O/r000", "success", "full", at, &at)
	old, err := s.QueryConnectorStatusPage(ctx, ConnectorStatusQuery{Source: "dependabot", Limit: 100, AsOf: at})
	if err != nil || len(old.Items) != 100 || old.Total != 122 {
		t.Fatalf("legacy page items=%d total=%d error=%v", len(old.Items), old.Total, err)
	}
	all, err := s.ReadConfiguredDependabotAttempts(ctx, scopes, at)
	if err != nil || len(all) != 120 || all[119].ID != id {
		t.Fatalf("120 unpaginated reads did not all match: got %d, error=%v", len(all), err)
	}
	runs, err := s.ReadConfiguredDependabotAttempts(ctx, []string{"o/r119", "o/r000", "o/missing"}, at)
	if err != nil || len(runs) != 2 {
		t.Fatalf("expected 2 exact receipts: got %d, error=%v", len(runs), err)
	}
	if runs[0].Scope != "o/r119" || runs[0].ID != id || runs[0].Result != "failed" || runs[1].Scope != "o/r000" || !runs[1].StartedAt.Equal(older) {
		t.Fatal("wrong source, case, order, or latest attempt")
	}
	for _, run := range runs {
		if run.Connector != "dependabot" || run.Cursor != "" || run.Error != "" {
			t.Fatal("returned the wrong connector or private receipt metadata")
		}
	}
}

func TestReadConfiguredDependabotAttemptsDiscardsResultAfterBadReceipt(t *testing.T) {
	s := newConnectorStatusStore(t)
	ctx := context.Background()
	at := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	insertConnectorStatusRun(t, s, 1, "dependabot", "o/good", "success", "full", at, &at)
	bad := insertConnectorStatusRun(t, s, 2, "dependabot", "o/bad", "success", "full", at, &at)
	if _, err := s.db.ExecContext(ctx, `UPDATE ingest_runs SET finished_at='not-a-time' WHERE id=?`, bad); err != nil {
		t.Fatal(err)
	}
	runs, err := s.ReadConfiguredDependabotAttempts(ctx, []string{"o/good", "o/bad"}, at)
	if runs != nil || !errors.Is(err, ErrInvalidConnectorSnapshot) || strings.Contains(err.Error(), "not-a-time") {
		t.Fatalf("partial data or wrong error: count=%d err=%v", len(runs), err)
	}
}

func TestReadConfiguredDependabotAttemptsFailsClosedOnInputOrCancellation(t *testing.T) {
	s := newConnectorStatusStore(t)
	ctx := context.Background()
	at := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	for _, in := range [][]string{{"private/invalid/scope"}, {"o/name", "O/name"}, {"o/.."}, {"o/name", "o/name"}} {
		if runs, err := s.ReadConfiguredDependabotAttempts(ctx, in, at); runs != nil || err == nil || strings.Contains(err.Error(), in[0]) {
			t.Fatalf("invalid input not rejected safely: count=%d err=%v", len(runs), err)
		}
	}
	if runs, err := s.ReadConfiguredDependabotAttempts(ctx, make([]string, maxConfiguredDependabotScopes+1), at); runs != nil || !errors.Is(err, ErrConfiguredDependabotScopeLimit) {
		t.Fatalf("over-budget request: count=%d err=%v", len(runs), err)
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if runs, err := s.ReadConfiguredDependabotAttempts(cancelled, []string{"o/allowed"}, at); runs != nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled request: count=%d err=%v", len(runs), err)
	}
	if runs, err := s.ReadConfiguredDependabotAttempts(ctx, nil, at); runs != nil || err == nil {
		t.Fatalf("unavailable inventory treated as known empty: nil=%v err=%v", runs == nil, err)
	}
	for _, in := range [][]string{{}, {"o/missing"}} {
		if runs, err := s.ReadConfiguredDependabotAttempts(ctx, in, at); runs == nil || len(runs) != 0 || err != nil {
			t.Fatalf("known empty read: nil=%v count=%d err=%v", runs == nil, len(runs), err)
		}
	}
}
