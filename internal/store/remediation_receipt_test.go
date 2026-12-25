package store

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
)

// Each call signals that it has read the reservation and released the store
// lock. The test then chooses the order of the two provider responses.
type remediationGate struct {
	entered chan struct{}
	reply   chan RemediationReceipt
}

func (g remediationGate) wait(ctx context.Context) (RemediationReceipt, error) {
	close(g.entered)
	select {
	case receipt := <-g.reply:
		return receipt, nil
	case <-ctx.Done():
		return RemediationReceipt{}, ctx.Err()
	}
}

type gatedRemediation struct {
	*simulatedRemediation
	execute, lookup remediationGate
}

func (p *gatedRemediation) Execute(ctx context.Context, key RemediationKey, target RemediationTarget) (RemediationReceipt, error) {
	if _, err := p.simulatedRemediation.Execute(ctx, key, target); err != nil {
		return RemediationReceipt{}, err
	}
	return p.execute.wait(ctx)
}

func (p *gatedRemediation) Lookup(ctx context.Context, key RemediationKey) (RemediationReceipt, error) {
	if _, err := p.simulatedRemediation.Lookup(ctx, key); err != nil {
		return RemediationReceipt{}, err
	}
	return p.lookup.wait(ctx)
}

func TestRemediationOverlappingReceipts(t *testing.T) {
	for _, tc := range []struct {
		name              string
		lookupFirst       bool
		first, late, want string
		conflict          bool
	}{
		{"lookup unknown then execute succeeds", true, "unknown", "succeeded", "succeeded", false},
		{"lookup unknown then execute fails", true, "unknown", "failed", "failed", false},
		{"execute unknown then lookup succeeds", false, "unknown", "succeeded", "succeeded", false},
		{"lookup settled before execute", true, "failed", "succeeded", "failed", true},
		{"execute settled before lookup", false, "succeeded", "failed", "succeeded", true},
		{"duplicate success", true, "succeeded", "succeeded", "succeeded", true},
		{"duplicate uncertainty", true, "unknown", "unknown", "unknown", true},
		{"late uncertainty", false, "succeeded", "unknown", "succeeded", true},
		{"different reservation", true, "unknown", "other id", "unknown", true},
		{"different digest", true, "unknown", "other digest", "unknown", true},
		{"different target", true, "unknown", "other commit", "unknown", true},
		{"different replacement", true, "unknown", "other image", "unknown", true},
		{"incomplete success", true, "unknown", "missing PR", "unknown", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newRemediationFixture(t)
			r := f.approve(t)
			gate := func() remediationGate { return remediationGate{make(chan struct{}), make(chan RemediationReceipt, 1)} }
			p := &gatedRemediation{&f.provider, gate(), gate()}
			f.w.provider = p
			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			var wg sync.WaitGroup
			defer func() { cancel(); wg.Wait() }()

			type outcome struct {
				record RemediationRecord
				err    error
			}
			start := func(g remediationGate, call func(context.Context, RemediationAccess, RemediationKey) (RemediationRecord, error)) func(RemediationReceipt) outcome {
				t.Helper()
				done := make(chan outcome, 1)
				wg.Go(func() {
					got, err := call(ctx, f.author, r.Key)
					done <- outcome{got, err}
				})
				select {
				case <-g.entered:
				case early := <-done:
					t.Fatalf("provider not reached: %+v", early)
				case <-ctx.Done():
					t.Fatal(ctx.Err())
				}
				return func(receipt RemediationReceipt) outcome {
					g.reply <- receipt
					return <-done
				}
			}
			execute := start(p.execute, f.w.Execute)
			lookup := start(p.lookup, f.w.Reconcile)
			first, late := execute, lookup
			firstStep, lastStep := "receipt", "reconcile"
			if tc.lookupFirst {
				first, late = lookup, execute
				firstStep, lastStep = lastStep, firstStep
			}
			response := func(kind string) RemediationReceipt {
				res := f.provider.receipt
				switch kind {
				case "succeeded":
					return res
				case "unknown":
					return RemediationReceipt{}
				case "failed":
					res.Result, res.PRNumber, res.Merged = "failed", 0, false
				case "other id":
					res.Key.ID = "00000000-0000-4000-a000-000000000099"
				case "other digest":
					res.Key.Digest = "sha256:" + strings.Repeat("0", 64)
				case "other commit":
					res.Commit = strings.Repeat("2", 40)
				case "other image":
					res.Replacement = "sha256:" + strings.Repeat("f", 64)
				case "missing PR":
					res.PRNumber = 0
				default:
					t.Fatalf("unknown response %q", kind)
				}
				return res
			}
			early := first(response(tc.first))
			if early.err != nil || early.record.State != tc.first || early.record.Revision != 4 || early.record.Step != firstStep {
				t.Fatalf("first response: %+v, err=%v", early.record, early.err)
			}
			second := late(response(tc.late))
			final := second.record
			if tc.conflict {
				if !errors.Is(second.err, ErrRemediationConflict) {
					t.Fatalf("unexpected late response: %+v err=%v", second.record, second.err)
				}
				final = early.record
			} else if second.err != nil || final.Revision != 5 || final.Step != lastStep {
				t.Fatalf("lost definitive %s after %s: revision=%d state=%q err=%v", tc.late, tc.first, final.Revision, final.State, second.err)
			}
			wantVerification := ""
			if tc.want == "succeeded" {
				wantVerification = "pending"
			}
			if final.State != tc.want || final.Receipt != response(tc.want) || final.Verification != wantVerification {
				t.Fatalf("want %q, got %+v", tc.want, final)
			}

			if err := f.s.Close(); err != nil {
				t.Fatal(err)
			}
			f.open(t)
			if _, err := f.w.Execute(ctx, f.author, r.Key); !errors.Is(err, ErrRemediationConflict) {
				t.Fatalf("resend: %v", err)
			}
			if tc.want != "unknown" {
				if _, err := f.w.Reconcile(ctx, f.author, r.Key); !errors.Is(err, ErrRemediationConflict) {
					t.Fatalf("settled lookup: %v", err)
				}
			}
			if p.calls.Load() != 1 || p.lookups.Load() != 1 {
				t.Fatalf("executions=%d lookups=%d", p.calls.Load(), p.lookups.Load())
			}
			history, err := f.w.History(ctx, f.reviewer, r.Key.ID)
			if err != nil || len(history) != final.Revision || history[3] != early.record || history[len(history)-1] != final {
				t.Fatalf("history after restart: %d revisions, err=%v", len(history), err)
			}
			events, err := f.s.QueryEvents(ctx, "remediation:"+r.Key.ID)
			if err != nil || len(events) != len(history) {
				t.Fatalf("events=%d err=%v", len(events), err)
			}
			for i, h := range history {
				e := events[i]
				if h.Revision != i+1 || h.Key != r.Key || h.Preview != r.Preview || e.ID != h.EventID ||
					e.EventType != "remediation."+h.Step || e.Actor != "web:"+h.Actor || e.BeforeRef != r.Key.Digest ||
					e.AfterRef != journalDigest([]byte(securityQueryTestJSON(t, h))) || (i > 0 && h.Approver != r.Approver) {
					t.Fatalf("inconsistent audit at revision %d: %+v", i+1, e)
				}
			}
		})
	}
}
