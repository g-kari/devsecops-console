package notification

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/model"
)

func queueDigest(t *testing.T, b *FindingBatcher, at time.Time) {
	t.Helper()
	if err := b.Queue(t.Context(), at); err != nil {
		t.Fatal(err)
	}
}

func flushDigest(t *testing.T, b *FindingBatcher, at time.Time) string {
	t.Helper()
	var sent string
	if err := b.Flush(t.Context(), at, func(_ context.Context, _, text string) Delivery {
		if sent != "" || text == "" {
			t.Fatal("expected at most one nonempty digest")
		}
		sent = text
		return Delivery{Delivered: true}
	}); err != nil {
		t.Fatal(err)
	}
	return sent
}

func TestFindingBatchReservedObservationBelongsToItsCollector(t *testing.T) {
	f := newDigestFixture(t)
	f.allowed = f.allowed[:1]
	a := f.allowed[0]
	other := a
	other.Target.Subject = "30000000-0000-4000-8000-000000000003"
	f.cfg.NotifyMinSeverity = "high"
	b := f.batch(t, "slack", "collector-a")
	f.run(t, a, f.start, "success", "full", "open", model.SeverityHigh)
	queueDigest(t, b, f.start)
	// A second principal observes the exact same native finding just after A.
	f.run(t, other, f.start.Add(time.Nanosecond), "success", "full", "fixed", model.SeverityCritical)
	f.open(t)
	b = f.batch(t, "slack", "collector-a")
	got := flushDigest(t, b, f.start.Add(time.Hour))
	if !strings.Contains(got, "高 1") || strings.Contains(got, "重大 1") || strings.Contains(got, "解消") {
		t.Fatalf("collector B replaced A's queued observation: %q", got)
	}
	f.run(t, other, f.start.Add(2*time.Hour), "success", "full", "open", model.SeverityCritical)
	queueDigest(t, b, f.start.Add(2*time.Hour))
	if text := flushDigest(t, b, f.start.Add(3*time.Hour)); text != "" {
		t.Fatalf("resent on B's update: %s", text)
	}
}

func TestFindingBatchFailedObservationRetainsConfirmedLifecycle(t *testing.T) {
	for _, tc := range []struct{ name, initial, after, want string }{
		{"explicit resolution", "open", "fixed", "検出元で解消 1"},
		{"reopen", "fixed", "open", "再発 1"},
		{"still active", "open", "open", "取得確認 1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newDigestFixture(t)
			f.allowed = f.allowed[:1]
			f.cfg.NotificationInterval = 0
			b := f.batch(t, "discord", "test")
			step := func(offset time.Duration, result, coverage, state string) string {
				t.Helper()
				at := f.start.Add(offset)
				f.run(t, f.allowed[0], at, result, coverage, state, model.SeverityHigh)
				queueDigest(t, b, at)
				return flushDigest(t, b, at)
			}
			if text := step(0, "success", "full", tc.initial); text == "" {
				t.Fatal("missing initial snapshot")
			}
			// The observation is committed while the run is still in progress.
			// Only afterwards does collection fail.
			failedState := "fixed"
			if tc.initial == "fixed" {
				failedState = "open"
			}
			if text := step(time.Minute, "failed", "unknown", failedState); !strings.Contains(text, "取得失敗 1") || strings.Contains(text, "解消") || strings.Contains(text, "再発") {
				t.Fatalf("failed collection changed lifecycle: %q", text)
			}
			f.open(t)
			b = f.batch(t, "discord", "test")
			if text := step(2*time.Minute, "success", "full", tc.after); !strings.Contains(text, tc.want) || strings.Contains(text, "新規確認") || strings.Contains(text, "初回確認") {
				t.Fatalf("after failed run: want %q without a new finding, got %q", tc.want, text)
			}
		})
	}
}

func TestFindingBatchFilteredSeveritySurvivesOtherSourceDelivery(t *testing.T) {
	f := newDigestFixture(t)
	f.cfg.NotificationInterval = 0
	f.cfg.NotifyMinSeverity = "high"
	f.run(t, f.allowed[0], f.start, "success", "full", "open", model.SeverityHigh)
	b := f.batch(t, "slack", "test")
	queueDigest(t, b, f.start)
	if got := flushDigest(t, b, f.start); !strings.Contains(got, "高 1") {
		t.Fatal(got)
	}
	f.cfg.NotifyMinSeverity = "critical"
	f.run(t, f.allowed[2], f.start.Add(time.Minute), "failed", "unknown", "", "")
	queueDigest(t, b, f.start.Add(time.Minute))
	if got := flushDigest(t, b, f.start.Add(time.Minute)); !strings.Contains(got, "取得失敗 1") || strings.Contains(got, "dependabot") {
		t.Fatal(got)
	}
	f.open(t)
	f.cfg.NotifyMinSeverity = "high"
	b = f.batch(t, "slack", "test")
	queueDigest(t, b, f.start.Add(2*time.Minute))
	if got := flushDigest(t, b, f.start.Add(2*time.Minute)); got != "" {
		t.Fatalf("threshold change replayed an unchanged finding: %q", got)
	}
}

func TestFindingBatchRetryStartsWhenResponseArrives(t *testing.T) {
	f := newDigestFixture(t)
	f.cfg.NotificationInterval = 0
	b := f.batch(t, "discord", "delayed")
	queueDigest(t, b, f.start)
	clock := f.start
	b.now = func() time.Time { return clock }
	err := b.Flush(t.Context(), clock, func(context.Context, string, string) Delivery {
		clock = clock.Add(15 * time.Second)
		return Delivery{Rejected: true, RetryAfter: time.Minute}
	})
	if !errors.Is(err, ErrDeliveryRejected) {
		t.Fatal(err)
	}
	f.open(t)
	b = f.batch(t, "discord", "delayed")
	deadline := clock.Add(time.Minute)
	if text := flushDigest(t, b, deadline.Add(-time.Nanosecond)); text != "" {
		t.Fatalf("retried before the full wait elapsed: %q", text)
	}
	if text := flushDigest(t, b, deadline); text == "" {
		t.Fatal("retry was postponed")
	}
}

func TestFindingBatchReconciliationPreservesFirstUpdateDeadline(t *testing.T) {
	for _, delay := range []time.Duration{10 * time.Minute, 235 * time.Minute} {
		t.Run(delay.String(), func(t *testing.T) {
			f := newDigestFixture(t)
			f.allowed = f.allowed[:1]
			f.run(t, f.allowed[0], f.start, "success", "full", "open", model.SeverityHigh)
			b := f.batch(t, "slack", "test")
			queueDigest(t, b, f.start)
			var id string
			err := b.Flush(t.Context(), f.start.Add(time.Hour), func(_ context.Context, attempt, _ string) Delivery { id = attempt; return Delivery{} })
			if !errors.Is(err, ErrDeliveryUnknown) {
				t.Fatal(err)
			}
			update := f.start.Add(65 * time.Minute)
			f.run(t, f.allowed[0], update, "success", "full", "open", model.SeverityCritical)
			queueDigest(t, b, update)
			queueDigest(t, b, update.Add(5*time.Minute))
			f.open(t)
			b = f.batch(t, "slack", "test")
			now := update.Add(delay)
			if err := b.Reconcile(t.Context(), id, true, now); err != nil {
				t.Fatal(err)
			}
			f.open(t)
			b = f.batch(t, "slack", "test")
			deadline := update.Add(time.Hour)
			if now.Before(deadline) {
				if got := flushDigest(t, b, deadline.Add(-time.Nanosecond)); got != "" {
					t.Fatalf("early update: %s", got)
				}
				now = deadline
			}
			if got := flushDigest(t, b, now); !strings.Contains(got, "重大 1") || !strings.Contains(got, "更新 1") {
				t.Fatalf("missing due change at %v: %q", now, got)
			}
			if got := flushDigest(t, b, now.Add(time.Hour)); got != "" {
				t.Fatalf("update delivered twice: %q", got)
			}
		})
	}
}

func TestFindingBatchRevertedUpdateDependsOnConfirmedOutcome(t *testing.T) {
	for _, delivered := range []bool{true, false} {
		f := newDigestFixture(t)
		f.allowed = f.allowed[:1]
		b := f.batch(t, "slack", "reverted")
		queue := func(offset time.Duration, severity model.Severity) {
			t.Helper()
			at := f.start.Add(offset)
			f.run(t, f.allowed[0], at, "success", "full", "open", severity)
			queueDigest(t, b, at)
		}
		queue(0, model.SeverityHigh)
		if got := flushDigest(t, b, f.start.Add(time.Hour)); !strings.Contains(got, "高 1") {
			t.Fatal(got)
		}
		queue(2*time.Hour, model.SeverityCritical)
		var id string
		err := b.Flush(t.Context(), f.start.Add(3*time.Hour), func(_ context.Context, attempt, _ string) Delivery { id = attempt; return Delivery{} })
		if !errors.Is(err, ErrDeliveryUnknown) {
			t.Fatal(err)
		}
		queue(4*time.Hour, model.SeverityHigh)
		f.open(t)
		b = f.batch(t, "slack", "reverted")
		now := f.start.Add(6 * time.Hour)
		if err := b.Reconcile(t.Context(), id, delivered, now); err != nil {
			t.Fatal(err)
		}
		got := flushDigest(t, b, now)
		if delivered && (!strings.Contains(got, "高 1") || !strings.Contains(got, "更新 1")) || !delivered && got != "" {
			t.Fatalf("delivered=%t, unexpected follow-up: %q", delivered, got)
		}
	}
}

func TestFindingBatchReconciledEmptyWindowCannotAccelerateNextChange(t *testing.T) {
	for _, tc := range []struct {
		name               string
		flushOnAck, legacy bool
	}{
		{"flush before restart", true, false},
		{"restart immediately", false, false},
		{"previously persisted raw fingerprint", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newDigestFixture(t)
			f.allowed = f.allowed[:1]
			at := func(minutes int) time.Time { return f.start.Add(time.Duration(minutes) * time.Minute) }
			b := f.batch(t, "slack", "empty-window")
			f.run(t, f.allowed[0], at(0), "success", "full", "open", model.SeverityHigh)
			queueDigest(t, b, at(0))
			var id string
			err := b.Flush(t.Context(), at(60), func(_ context.Context, attempt, text string) Delivery {
				if !strings.Contains(text, "高 1") {
					t.Fatal(text)
				}
				id = attempt
				return Delivery{}
			})
			if !errors.Is(err, ErrDeliveryUnknown) {
				t.Fatal(err)
			}
			// A verified zero is not a resolution. Both receipts have the
			// same visible coverage and the retained high finding is unchanged.
			f.run(t, f.allowed[0], at(65), "success", "full", "", "")
			if tc.legacy {
				// Reproduce a pending raw fingerprint written before the fix.
				current, err := f.db.FindingNotificationSnapshot(t.Context(), at(65), f.cfg, f.allowed)
				if err != nil {
					t.Fatal(err)
				}
				keepConfirmedStatus(nil, current)
				body, err := json.Marshal(current)
				if err != nil {
					t.Fatal(err)
				}
				if err := f.db.ScheduleFindingUpdate(t.Context(), b.scope, id, fmt.Sprintf("%x", sha256.Sum256(body)), at(125)); err != nil {
					t.Fatal(err)
				}
			} else {
				queueDigest(t, b, at(65))
			}
			if err := b.Reconcile(t.Context(), id, true, at(300)); err != nil {
				t.Fatal(err)
			}
			if tc.flushOnAck {
				if got := flushDigest(t, b, at(300)); got != "" {
					t.Fatalf("empty change sent: %q", got)
				}
			}
			f.open(t)
			b = f.batch(t, "slack", "empty-window")
			if due, err := f.db.DueNotifications(b.scope, at(300)); err != nil || len(due) != 0 {
				t.Errorf("empty window survived reconciliation: %d batches, %v", len(due), err)
			}
			f.run(t, f.allowed[0], at(305), "success", "full", "open", model.SeverityCritical)
			queueDigest(t, b, at(305))
			for _, early := range []time.Time{at(305), at(365).Add(-time.Nanosecond)} {
				if got := flushDigest(t, b, early); got != "" {
					t.Fatalf("early change at %v: %q", early, got)
				}
			}
			if got := flushDigest(t, b, at(365)); !strings.Contains(got, "更新 1") || !strings.Contains(got, "重大 1") || strings.Contains(got, "解消") {
				t.Fatalf("missing critical change at 365 minutes: %q", got)
			}
			f.open(t)
			b = f.batch(t, "slack", "empty-window")
			queueDigest(t, b, at(365))
			if got := flushDigest(t, b, at(425)); got != "" {
				t.Fatalf("duplicate change after restart: %q", got)
			}
		})
	}
}

func TestFindingBatchReconciledRealChangeSurvivesMonitoringHold(t *testing.T) {
	f := newDigestFixture(t)
	// Other subscriptions remain visible when the repository is excluded.
	b := f.batch(t, "discord", "held")
	f.run(t, f.allowed[0], f.start, "success", "full", "open", model.SeverityHigh)
	queueDigest(t, b, f.start)
	var id string
	err := b.Flush(t.Context(), f.start.Add(time.Hour), func(_ context.Context, attempt, _ string) Delivery { id = attempt; return Delivery{} })
	if !errors.Is(err, ErrDeliveryUnknown) {
		t.Fatal(err)
	}
	update := f.start.Add(65 * time.Minute)
	f.run(t, f.allowed[0], update, "success", "full", "open", model.SeverityCritical)
	queueDigest(t, b, update)
	now := f.start.Add(300 * time.Minute)
	f.cfg.Targets[0].Excludes = []string{"private-repo"}
	if err := b.Reconcile(t.Context(), id, true, now); err != nil {
		t.Fatal(err)
	}
	if got := flushDigest(t, b, now); got != "" {
		t.Fatalf("excluded update sent: %q", got)
	}
	queueDigest(t, b, now)
	f.open(t)
	b = f.batch(t, "discord", "held")
	f.cfg.Targets[0].Excludes = nil
	if got := flushDigest(t, b, now.Add(time.Minute)); !strings.Contains(got, "重大 1") || !strings.Contains(got, "更新 1") {
		t.Fatalf("lost original deadline during exclusion: %q", got)
	}
	if got := flushDigest(t, b, now.Add(time.Hour)); got != "" {
		t.Fatalf("duplicate: %q", got)
	}
}
