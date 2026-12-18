package enrichmentrefresh

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/enrichmentjournal"
	"github.com/g-kari/dependabot-alert-notice/internal/enrichmentrelease"
	"github.com/g-kari/dependabot-alert-notice/internal/store"
)

// Faults occur after real Store returns. Mutate every outgoing argument after
// use, including nested evidence, to detect aliases across phases.
type reservedProbe struct {
	ReservedRepository
	steps []string
	after func(context.Context, string, any) error
}

func (p *reservedProbe) observe(ctx context.Context, step string, value any, err error) error {
	p.steps = append(p.steps, step)
	if err != nil || p.after == nil {
		return err
	}
	return p.after(ctx, step, value)
}

func (p *reservedProbe) ReserveSecurityEnrichmentOperation(ctx context.Context, req store.SecurityEnrichmentReservationRequest) (store.SecurityEnrichmentReservationAcknowledgement, error) {
	ack, err := p.ReservedRepository.ReserveSecurityEnrichmentOperation(ctx, req)
	err = p.observe(ctx, "reserve", &ack, err)
	return ack, err
}

func (p *reservedProbe) QuerySecurityEnrichmentRefreshTargets(ctx context.Context, after string, limit int) (store.SecurityEnrichmentRefreshTargetPage, error) {
	page, err := p.ReservedRepository.QuerySecurityEnrichmentRefreshTargets(ctx, after, limit)
	err = p.observe(ctx, "query", &page, err)
	return page, err
}

func (p *reservedProbe) AppendSecurityEnrichmentFencedCheckpoint(ctx context.Context, req store.SecurityEnrichmentFencedRequest) (store.SecurityEnrichmentFencedAcknowledgement, error) {
	ack, err := p.ReservedRepository.AppendSecurityEnrichmentFencedCheckpoint(ctx, req)
	err = p.observe(ctx, "append-"+string(req.Checkpoint.Checkpoint.Stage), &ack, err)
	mutateJournalArgument(&req.Checkpoint)
	return ack, err
}

func (p *reservedProbe) ApplySecurityEnrichmentFencedRefresh(ctx context.Context, req store.SecurityEnrichmentFencedRequest) (store.SecurityEnrichmentFencedProof, error) {
	proof, err := p.ReservedRepository.ApplySecurityEnrichmentFencedRefresh(ctx, req)
	err = p.observe(ctx, "apply-"+string(req.Checkpoint.Checkpoint.Stage), &proof, err)
	mutateJournalArgument(&req.Checkpoint)
	return proof, err
}

func (p *reservedProbe) ReleaseSecurityEnrichmentOperation(ctx context.Context, req enrichmentrelease.ReleaseRequest) (store.SecurityEnrichmentReleaseAcknowledgement, error) {
	ack, err := p.ReservedRepository.ReleaseSecurityEnrichmentOperation(ctx, req)
	err = p.observe(ctx, "release", &ack, err)
	mutateJournalArgument(&req.Terminal)
	return ack, err
}

func TestReservedManualWrongSuccessReceiptKeepsActiveGeneration(t *testing.T) {
	db, raw := recoveryContractStore(t)
	h := harness(t, db)
	ctx, in := context.Background(), reservedInput(90)
	probe := &reservedProbe{ReservedRepository: db}
	var committed string
	probe.after = func(_ context.Context, step string, value any) error {
		if step == "apply-complete" {
			proof := value.(*store.SecurityEnrichmentFencedProof)
			committed = proof.Business.Receipt
			if !strings.HasPrefix(committed, "refresh-success-v1:sha256:") {
				t.Fatalf("missing real success receipt: %q", committed)
			}
			// Change exactly one hex digit without changing the receipt format.
			last := "0"
			if strings.HasSuffix(committed, last) {
				last = "1"
			}
			proof.Business.Receipt = committed[:len(committed)-1] + last
		}
		return nil
	}
	c := reservedController(t, probe, h)
	out, replay, err := c.Call(ctx, in)
	if committed == "" || !errors.Is(err, ErrPending) || replay || out.State != "pending" || out.Outcome != "pending" || out.Advance || out.NextAfter != in.Request.After {
		t.Fatalf("wrong success receipt published: %+v replay=%v err=%v", out, replay, err)
	}
	var head, active, certificates int
	var receipt string
	if err := raw.QueryRow(`SELECT o.head_sequence, i.cursor,
		(SELECT count(*) FROM security_enrichment_source_generations g WHERE g.active_operation_id=o.operation_id AND g.active_intent_id=? AND g.generation=1),
		(SELECT count(*) FROM security_enrichment_release_certificates)
		FROM security_enrichment_operations o JOIN ingest_runs i ON i.id=o.run_id
		WHERE o.operation_id=? AND i.result='success'`, in.IntentID, in.OperationID).Scan(&head, &receipt, &active, &certificates); err != nil {
		t.Fatal(err)
	}
	if head != 3 || active != 1 || certificates != 0 || receipt != committed || probe.steps[len(probe.steps)-1] != "apply-complete" {
		t.Errorf("mismatched proof advanced past Complete: head=%d active=%d certificates=%d steps=%v", head, active, certificates, probe.steps)
	}
	before := recoveryContractTables(t, raw)
	again, cached, err := c.Call(ctx, in)
	if !errors.Is(err, ErrPending) || !cached || again != out || h.uuidCalls != 1 || h.fetchCalls != 1 || h.clockCalls != 3 {
		t.Fatalf("replay changed pending result: %+v %v", again, err)
	}
	other := &reservedProbe{ReservedRepository: db}
	next := reservedInput(91)
	next.ExpectedGeneration, next.Request.After = 1, "zzzz"
	got, _, err := reservedController(t, other, h).Call(ctx, next)
	if !errors.Is(err, ErrPending) || got.State != "pending" || !slices.Equal(other.steps, []string{"reserve"}) || before != recoveryContractTables(t, raw) {
		t.Fatalf("another controller acquired next generation: %+v err=%v steps=%v", got, err, other.steps)
	}
}

func TestReservedManualUnknownStopsAtExactPhaseAndRetainsPrivateEvidence(t *testing.T) {
	for _, tc := range []struct{ step, fault string }{
		{"reserve", "cancel"}, {"reserve", "intent"}, {"reserve", "generation"}, {"reserve", "digest"},
		{"append-begin", "lost"}, {"append-begin", "replay"}, {"append-begin", "sequence"},
		{"apply-begin", "lost"}, {"apply-begin", "cancel"}, {"apply-begin", "replay"}, {"apply-begin", "business"},
		{"append-complete", "lost"}, {"append-complete", "generation"}, {"append-fail", "lost"},
		{"apply-complete", "lost"}, {"apply-complete", "head"}, {"apply-complete", "receipt"},
		{"apply-fail", "lost"}, {"apply-fail", "replay"}, {"append-returned", "lost"},
		{"append-returned", "cancel"}, {"release", "lost"}, {"release", "certificate"}, {"release", "digest"},
	} {
		t.Run(tc.step+"/"+tc.fault, func(t *testing.T) {
			db, raw := recoveryContractStore(t)
			h := harness(t, db)
			phase := "complete"
			if strings.HasSuffix(tc.step, "-fail") {
				h.fetchError, phase = errSyntheticStore, "fail"
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			probe := &reservedProbe{ReservedRepository: db}
			in := reservedInput(5)
			in.Request.After = "!"
			c := reservedController(t, probe, h)
			injected := false
			probe.after = func(_ context.Context, step string, value any) error {
				if step != tc.step {
					return nil
				}
				injected = true
				if step == "release" {
					snapshot, ok := c.Snapshot(in.OperationID)
					if !ok || snapshot.State != "calling" || snapshot.Advance || snapshot.Outcome != "" {
						t.Fatalf("published before certificate acknowledgement: %+v", snapshot)
					}
				}
				switch tc.fault {
				case "cancel":
					cancel()
				case "lost":
					return errSyntheticStore
				default:
					switch ack := value.(type) {
					case *store.SecurityEnrichmentReservationAcknowledgement:
						switch tc.fault {
						case "intent":
							ack.IntentID = manualOperationID(2222)
						case "generation":
							ack.Generation++
						case "digest":
							ack.Journal.Digest = ""
						}
					case *store.SecurityEnrichmentFencedAcknowledgement:
						switch tc.fault {
						case "generation":
							ack.Generation++
						case "sequence":
							ack.Sequence--
						case "replay":
							ack.Replay = true
						}
					case *store.SecurityEnrichmentFencedProof:
						switch tc.fault {
						case "head":
							ack.HeadSequence++
						case "business":
							ack.Business.State = "success"
						case "receipt":
							ack.Business.Receipt = strings.Repeat("PRIVATE", 1000)
						case "replay":
							ack.Acknowledgement.Replay = true
						}
					case *store.SecurityEnrichmentReleaseAcknowledgement:
						if tc.fault == "certificate" {
							*ack.Certificate.RunID = manualOperationID(998)
						} else {
							ack.CertificateDigest = ""
						}
					}
				}
				return nil
			}
			got, cached, err := c.Call(ctx, in)
			if !injected || !errors.Is(err, ErrPending) || cached || got.State != "pending" || got.Outcome != "pending" || got.Advance || got.NextAfter != in.Request.After || got.Exhausted {
				t.Fatalf("uncertain phase published progress: %+v %v steps=%v", got, err, probe.steps)
			}
			want := []string{"reserve", "query", "append-begin", "apply-begin", "append-" + phase, "apply-" + phase, "append-returned", "release"}
			idx := slices.Index(want, tc.step)
			if !slices.Equal(probe.steps, want[:idx+1]) {
				t.Fatalf("expected stop at %s, got %v", tc.step, probe.steps)
			}
			uuid, clocks, fetch := 0, 0, 0
			if idx >= 2 {
				uuid, clocks = 1, 1
			}
			if idx >= 4 {
				fetch, clocks = 1, 3
				if phase == "fail" {
					clocks = 2
				}
			}
			record := c.manual.operations[in.OperationID]
			run := record.reserved
			if !record.preservationUnknown || h.uuidCalls != uuid || h.clockCalls != clocks || h.fetchCalls != fetch || strings.Contains(jsonValue(t, got), "PRIVATE") {
				t.Fatalf("lost gate or repeated work: got=%+v uuid=%d clocks=%d fetch=%d", got, h.uuidCalls, h.clockCalls, h.fetchCalls)
			}
			if idx >= 2 && (record.retained == nil || record.retained.Attempt.RunID != got.RunID || record.retained.Attempt.StartedAt != h.times[0] ||
				strings.Contains(jsonValue(t, run.current)+jsonValue(t, record.retained), "PRIVATE")) {
				t.Fatal("mutated or missing private evidence")
			}
			before := recoveryContractTables(t, raw)
			checkCtx := context.Background()
			if tc.step == "release" {
				request := enrichmentrelease.ReleaseRequest{
					Reservation: enrichmentrelease.ReservationRequest{IntentID: in.IntentID, ExpectedGeneration: in.ExpectedGeneration, Reserved: run.root.Reserved, ReservedDigest: run.root.ReservedDigest},
					Terminal:    run.current.Checkpoint, TerminalDigest: run.current.CheckpointDigest,
				}
				proof, err := db.ReadSecurityEnrichmentRelease(checkCtx, request)
				if err != nil || proof.State != "matched" {
					t.Fatalf("missing actual released proof: %+v %v", proof, err)
				}
			} else if strings.HasPrefix(tc.step, "apply-") {
				proof, err := db.ReadSecurityEnrichmentFencedRefresh(checkCtx, run.current)
				if err != nil || proof.State != "matched" || !proof.Acknowledgement.Replay {
					t.Fatalf("missing actual committed business proof: %+v %v", proof, err)
				}
			}
			if _, err := c.manual.Reconcile(checkCtx, in.OperationID); !errors.Is(err, ErrPending) {
				t.Fatalf("ordinary read cleared unknown: %v", err)
			}
			if _, err := c.manual.ReconcileJournalTerminal(checkCtx, in.OperationID); !errors.Is(err, ErrManualInvalid) {
				t.Fatalf("terminal recovery unexpectedly enabled: %v", err)
			}
			again, replay, err := c.Call(checkCtx, in)
			if !errors.Is(err, ErrPending) || !replay || got != again || !record.preservationUnknown || len(probe.steps) != idx+1 || before != recoveryContractTables(t, raw) {
				t.Fatalf("proof/replay released private unknown: %+v %v", again, err)
			}
			if _, _, err := c.Call(checkCtx, reservedInput(6)); !errors.Is(err, ErrManualPendingSource) {
				t.Fatalf("source unblocked: %v", err)
			}
		})
	}
}

func TestReservedManualCanceledFetchSharesOneCleanupDeadlineAndExactFailure(t *testing.T) {
	db := contractStore(t, true)
	h := harness(t, db)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	h.fetchHook = func(context.Context) { cancel() }
	probe := &reservedProbe{ReservedRepository: db}
	var cleanup context.Context
	probe.after = func(got context.Context, step string, _ any) error {
		if ctx.Err() == nil {
			if got != ctx {
				t.Errorf("caller context replaced at %s", step)
			}
			return nil
		}
		if cleanup == nil {
			cleanup = got
		}
		deadline, ok := got.Deadline()
		if got != cleanup || got.Err() != nil || !ok || time.Until(deadline) > cleanupBudget {
			t.Errorf("cleanup deadline lost or renewed at %s", step)
		}
		return nil
	}
	c := reservedController(t, probe, h)
	in := reservedInput(7)
	out, _, err := c.Call(ctx, in)
	if err != nil || out.Outcome != "failed" || out.State != "resolved" || out.Code != "canceled" || out.Advance || cleanup == nil || cleanup.Err() == nil || h.clockCalls != 2 || h.uuidCalls != 1 || h.fetchCalls != 1 {
		t.Fatalf("canceled fetch lost its exact failure: %+v err=%v steps=%v", out, err, probe.steps)
	}
	record := c.manual.operations[in.OperationID]
	expected := &store.SecurityEnrichmentRefreshFailure{Code: "canceled", FinishedAt: h.times[1]}
	if !reflect.DeepEqual(record.retained.ExpectedFailure, expected) || record.retained.Attempt.StartedAt != h.times[0] || record.retained.Attempt.RunID != out.RunID {
		t.Fatal("cancellation regenerated failure/clock/UUID")
	}
	if !slices.Equal(probe.steps, []string{"reserve", "query", "append-begin", "apply-begin", "append-fail", "apply-fail", "append-returned", "release"}) {
		t.Fatalf("unexpected cleanup: %v", probe.steps)
	}
}

func TestReservedManualOutOfPhaseCannotWrite(t *testing.T) {
	db := contractStore(t, true)
	h := harness(t, db)
	p := &reservedProbe{ReservedRepository: db}
	c := reservedController(t, p, h)
	in := reservedInput(8)
	out, _, err := c.Call(context.Background(), in)
	if err != nil || out.Outcome != "success" {
		t.Fatalf("mutating repository changed result: %+v %v", out, err)
	}
	record := c.manual.operations[in.OperationID]
	run := record.reserved
	if run.phase != stopped || run.fresh.Journal.Replay || run.fresh.Journal.Digest != run.root.ReservedDigest || record.retained.Completion.FinishedAt != h.times[2] || record.retained.Completion.Feed.ObservedAt != h.times[1] || *record.retained.Completion.Feed.Entries[0].EPSS != 0 {
		t.Fatal("fresh binding or exact clocks and evidence lost")
	}
	before := slices.Clone(p.steps)
	ctx := context.Background()
	if _, err := run.BeginSecurityEnrichmentRefresh(ctx, record.retained.Attempt); err == nil {
		t.Fatal("stale Begin accepted")
	}
	if _, err := run.CompleteSecurityEnrichmentRefresh(ctx, *record.retained.Completion); err == nil {
		t.Fatal("repeated Complete accepted")
	}
	if err := run.Preserve(ctx, *record.checkpoint); err == nil || !slices.Equal(before, p.steps) {
		t.Fatal("repeated terminal reached repository")
	}
	cp := adapterContractCheckpoint(t)
	cp.OperationID, cp.Request = in.OperationID, in.Request
	if err := (&reservedRun{input: in, repository: p}).Preserve(ctx, cp); err == nil || !slices.Equal(before, p.steps) {
		t.Fatal("Complete before reservation accepted")
	}
	if run.current.Checkpoint.Checkpoint.Stage != enrichmentjournal.Returned || strings.Contains(jsonValue(t, run.current), "PRIVATE") {
		t.Fatal("external argument mutation corrupted retained head")
	}
}

func TestReservedManualOwnsBoundedScanBeforeClock(t *testing.T) {
	for _, kind := range []string{"late-mutation", "oversize-id", "oversize-page"} {
		t.Run(kind, func(t *testing.T) {
			db := contractStore(t, true)
			h := harness(t, db)
			probe := &reservedProbe{ReservedRepository: db}
			probe.after = func(_ context.Context, step string, result any) error {
				if step != "query" {
					return nil
				}
				page := result.(*store.SecurityEnrichmentRefreshTargetPage)
				switch kind {
				case "late-mutation":
					h.clockHook = func(int) {
						page.Targets[0].FindingID = "PRIVATE-changed"
						page.Targets[0].Revision = strings.Repeat("0", 64)
					}
				case "oversize-id":
					page.Targets[0].FindingID = strings.Repeat("PRIVATE", 10000)
				case "oversize-page":
					page.Targets = make([]store.SecurityEnrichmentRefreshTarget, 201)
				}
				return nil
			}
			c := reservedController(t, probe, h)
			in := reservedInput(80)
			out, _, err := c.Call(context.Background(), in)
			if kind == "late-mutation" {
				if err != nil || out.Outcome != "success" || !out.Advance {
					t.Fatalf("page alias changed prepared attempt: %+v %v", out, err)
				}
			} else if !errors.Is(err, ErrManualExecution) || out.Code != "scan_failed" || out.Advance || out.RunID != "" || h.clockCalls+h.uuidCalls+h.fetchCalls != 0 {
				t.Fatalf("oversized scan admitted: %+v %v", out, err)
			}
		})
	}
}
