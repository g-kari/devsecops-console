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

// Reproduce the single raw destination fingerprint written by the old queue.
func queueLegacyDigest(t *testing.T, f *digestFixture, b *FindingBatcher, id string, at time.Time) {
	t.Helper()
	current, err := f.db.FindingNotificationSnapshot(t.Context(), at, f.cfg, f.allowed)
	if err != nil {
		t.Fatal(err)
	}
	keepConfirmedStatus(nil, current)
	body, err := json.Marshal(current)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.db.ScheduleFindingUpdate(t.Context(), b.scope, id, fmt.Sprintf("%x", sha256.Sum256(body)), at.Add(f.cfg.NotificationInterval)); err != nil {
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
	for _, tc := range []struct {
		delay  time.Duration
		legacy bool
	}{
		{10 * time.Minute, false},
		{235 * time.Minute, false},
		{235 * time.Minute, true},
	} {
		t.Run(fmt.Sprintf("%s/legacy=%t", tc.delay, tc.legacy), func(t *testing.T) {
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
			if tc.legacy {
				queueLegacyDigest(t, f, b, id, update)
			} else {
				queueDigest(t, b, update)
				queueDigest(t, b, update.Add(5*time.Minute))
			}
			f.open(t)
			b = f.batch(t, "slack", "test")
			now := update.Add(tc.delay)
			if err := b.Reconcile(t.Context(), id, true, now); err != nil {
				t.Fatal(err)
			}
			f.open(t)
			b = f.batch(t, "slack", "test")
			deadline := update.Add(time.Hour)
			if tc.legacy {
				queueDigest(t, b, now)
				if rows, err := f.db.DueNotifications(b.scope, deadline); err != nil || len(rows) != 1 {
					t.Fatalf("real legacy change lost original deadline: %v %v", rows, err)
				}
			}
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
		{"queue first after restart with a legacy deadline", false, true},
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
				queueLegacyDigest(t, f, b, id, at(65))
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
			if due, err := f.db.DueNotifications(b.scope, at(300)); err != nil || len(due) != 0 && (!tc.legacy || tc.flushOnAck) {
				t.Errorf("empty window survived reconciliation: %d batches, %v", len(due), err)
			}
			f.run(t, f.allowed[0], at(305), "success", "full", "open", model.SeverityCritical)
			queueDigest(t, b, at(305))
			f.open(t)
			b = f.batch(t, "slack", "empty-window")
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

func TestFindingBatchLegacyWindowUsesLastQueuedState(t *testing.T) {
	for _, tc := range []struct {
		name     string
		updates  []string
		flushAt  int
		wantDue  int
		excluded bool
	}{
		{"queue first", []string{"failed", "zero"}, 0, 365, false},
		{"flush before new observation", []string{"failed", "zero"}, 300, 365, false},
		{"flush after new observation", []string{"failed", "zero"}, 305, 365, false},
		{"several updates", []string{"failed", "partial", "failed", "zero"}, 0, 365, false},
		{"later observation was not queued", []string{"zero", "unqueued"}, 0, 365, false},
		{"real change after zero", []string{"failed", "zero", "critical"}, 0, 125, false},
		{"real change held during exclusion", []string{"zero", "failed", "critical"}, 300, 125, true},
		{"unverified reservation", []string{"failed", "unverified"}, 300, 125, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newDigestFixture(t)
			f.allowed = f.allowed[:1]
			at := func(m int) time.Time { return f.start.Add(time.Duration(m) * time.Minute) }
			b := f.batch(t, "discord", "legacy-updates")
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
			for i, update := range tc.updates {
				when := at(65 + 5*i)
				switch update {
				case "failed":
					f.run(t, f.allowed[0], when, "failed", "unknown", "", "")
				case "partial":
					f.run(t, f.allowed[0], when, "partial", "partial", "", "")
				case "zero":
					f.run(t, f.allowed[0], when, "success", "full", "", "")
				case "critical":
					f.run(t, f.allowed[0], when, "success", "full", "open", model.SeverityCritical)
				case "unqueued":
					f.run(t, f.allowed[0], when, "success", "full", "open", model.SeverityHigh)
					continue
				case "unverified":
					// The saved hash cannot be reproduced from the available
					// receipts. Today's unchanged summary alone proves nothing.
					f.run(t, f.allowed[0], when, "success", "full", "", "")
					opaque := fmt.Sprintf("%x", sha256.Sum256([]byte("unavailable legacy state")))
					if err := f.db.ScheduleFindingUpdate(t.Context(), b.scope, id, opaque, when.Add(time.Hour)); err != nil {
						t.Fatal(err)
					}
					continue
				default:
					t.Fatalf("unexpected update %q", update)
				}
				queueLegacyDigest(t, f, b, id, when)
			}
			if err := b.Reconcile(t.Context(), id, true, at(300)); err != nil {
				t.Fatal(err)
			}
			f.open(t)
			b = f.batch(t, "discord", "legacy-updates")
			requireDeadline := func(minute int) {
				t.Helper()
				for _, offset := range []time.Duration{-time.Nanosecond, 0} {
					rows, err := f.db.DueNotifications(b.scope, at(minute).Add(offset))
					if err != nil || offset == 0 && len(rows) != 1 || offset < 0 && len(rows) != 0 {
						t.Fatalf("want a single deadline at minute %d, offset %v: %v %v", minute, offset, rows, err)
					}
				}
			}
			requireDeadline(125)
			if tc.excluded {
				f.cfg.Targets[0].Excludes = []string{"private-repo"}
				queueDigest(t, b, at(300))
			}
			if tc.flushAt == 300 {
				if got := flushDigest(t, b, at(300)); got != "" {
					t.Fatalf("unexpected on restart: %s", got)
				}
				queueDigest(t, b, at(300))
			}
			if tc.flushAt == 300 && tc.wantDue == 125 {
				requireDeadline(125)
			}
			if tc.excluded {
				f.cfg.Targets[0].Excludes = nil
			}
			f.run(t, f.allowed[0], at(305), "success", "full", "open", model.SeverityCritical)
			if tc.flushAt == 305 {
				if got := flushDigest(t, b, at(305)); got != "" {
					t.Fatalf("old empty reservation sent new change: %s", got)
				}
			}
			queueDigest(t, b, at(305))
			f.open(t)
			b = f.batch(t, "discord", "legacy-updates")
			requireDeadline(tc.wantDue)
			if tc.wantDue == 365 {
				for _, when := range []time.Time{at(305), at(365).Add(-time.Nanosecond)} {
					if got := flushDigest(t, b, when); got != "" {
						t.Fatalf("early at %v: %s", when, got)
					}
				}
			}
			when := at(max(305, tc.wantDue))
			got := flushDigest(t, b, when)
			if !strings.Contains(got, "重大 1") || !strings.Contains(got, "更新 1") || strings.Contains(got, "解消") || strings.Contains(got, "取得失敗") {
				t.Fatalf("expected one critical update: %q", got)
			}
			if got := flushDigest(t, b, when); got != "" {
				t.Fatalf("duplicate at deadline: %s", got)
			}
			f.open(t)
			b = f.batch(t, "discord", "legacy-updates")
			queueDigest(t, b, when)
			if got := flushDigest(t, b, at(425)); got != "" {
				t.Fatalf("duplicate after restart: %s", got)
			}
		})
	}
}

func TestFindingBatchOtherSourceCannotConsumeHeldWindow(t *testing.T) {
	for _, first := range []string{"flush", "queue"} {
		t.Run(first+" first on readmission", func(t *testing.T) {
			f := newDigestFixture(t)
			at := func(m int) time.Time { return f.start.Add(time.Duration(m) * time.Minute) }
			b := f.batch(t, "discord", "hold-through-other-source")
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
			f.run(t, f.allowed[0], at(65), "success", "full", "open", model.SeverityCritical)
			queueDigest(t, b, at(65))
			f.cfg.Targets[0].Excludes = []string{"private-repo"}
			f.open(t)
			b = f.batch(t, "discord", "hold-through-other-source")
			if err := b.Reconcile(t.Context(), id, true, at(300)); err != nil {
				t.Fatal(err)
			}
			if got := flushDigest(t, b, at(300)); got != "" {
				t.Fatal(got)
			}
			f.run(t, f.allowed[2], at(301), "failed", "unknown", "", "")
			queueDigest(t, b, at(301))
			f.open(t)
			b = f.batch(t, "discord", "hold-through-other-source")
			if got := flushDigest(t, b, at(361).Add(-time.Nanosecond)); got != "" {
				t.Errorf("held deadline accelerated trivy: %s", got)
			}
			if got := flushDigest(t, b, at(361)); !strings.Contains(got, "trivy ・ 取得失敗 1") || strings.Contains(got, "dependabot") || strings.Contains(got, "重大 1") {
				t.Errorf("wrong trivy delivery: %q", got)
			}
			f.open(t)
			b = f.batch(t, "discord", "hold-through-other-source")
			if due, err := f.db.DueNotifications(b.scope, at(125)); err != nil || len(due) != 1 {
				t.Errorf("lost 125 minute deadline: %v %v", due, err)
			}
			f.cfg.Targets[0].Excludes = nil
			if first == "queue" {
				queueDigest(t, b, at(362))
			}
			got := flushDigest(t, b, at(362))
			if !strings.Contains(got, "更新 1") || !strings.Contains(got, "重大 1") || strings.Contains(got, "初回確認") || strings.Contains(got, "新規確認") || strings.Contains(got, "trivy") {
				t.Errorf("lost held change or comparison state: %q", got)
			}
			queueDigest(t, b, at(362))
			if got := flushDigest(t, b, at(422)); got != "" {
				t.Fatalf("late duplicate: %s", got)
			}
		})
	}
}

func TestFindingBatchReadmittedTargetRetriesBeforeLaterSourceDeadline(t *testing.T) {
	f := newDigestFixture(t)
	at := func(m int) time.Time { return f.start.Add(time.Duration(m) * time.Minute) }
	b := f.batch(t, "slack", "separate-deadlines")
	f.run(t, f.allowed[0], at(0), "success", "full", "open", model.SeverityHigh)
	queueDigest(t, b, at(0))
	if got := flushDigest(t, b, at(60)); !strings.Contains(got, "高 1") {
		t.Fatal(got)
	}
	f.run(t, f.allowed[0], at(65), "success", "full", "open", model.SeverityCritical)
	queueDigest(t, b, at(65))
	f.cfg.Targets[0].Excludes = []string{"private-repo"}
	f.run(t, f.allowed[2], at(301), "failed", "unknown", "", "")
	queueDigest(t, b, at(301))
	f.cfg.Targets[0].Excludes = nil
	var rejected string
	err := b.Flush(t.Context(), at(302), func(_ context.Context, _, text string) Delivery {
		rejected = text
		return Delivery{Rejected: true, RetryAfter: time.Minute}
	})
	if !errors.Is(err, ErrDeliveryRejected) || !strings.Contains(rejected, "更新 1") || !strings.Contains(rejected, "重大 1") || strings.Contains(rejected, "trivy") {
		t.Fatalf("wrong first delivery: %q %v", rejected, err)
	}
	f.open(t)
	b = f.batch(t, "slack", "separate-deadlines")
	if got := flushDigest(t, b, at(303).Add(-time.Nanosecond)); got != "" {
		t.Fatalf("early retry: %s", got)
	}
	if got := flushDigest(t, b, at(303)); got != rejected {
		t.Fatalf("changed retry: %s", got)
	}
	if got := flushDigest(t, b, at(361).Add(-time.Nanosecond)); got != "" {
		t.Fatalf("early second source: %s", got)
	}
	if got := flushDigest(t, b, at(361)); !strings.Contains(got, "trivy ・ 取得失敗 1") || strings.Contains(got, "dependabot") {
		t.Fatalf("wrong second delivery: %s", got)
	}
	queueDigest(t, b, at(362))
	if got := flushDigest(t, b, at(422)); got != "" {
		t.Fatalf("duplicate after retry: %s", got)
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
