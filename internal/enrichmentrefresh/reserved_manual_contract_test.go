package enrichmentrefresh

import (
	"context"
	"errors"
	"math"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/store"
)

func reservedInput(n int) ReservedManualRequest {
	return ReservedManualRequest{
		OperationID: manualOperationID(n), IntentID: manualOperationID(n + 1000),
		Request: Request{Connector: "epss_feed", Limit: 200},
	}
}

func reservedController(t *testing.T, repository ReservedRepository, h *fixtureHarness) *ReservedManualController {
	t.Helper()
	controller, err := NewReservedManualController(repository, h.service.Fetcher, h.service.Clock, h.service.NewUUID)
	if err != nil {
		t.Fatal(err)
	}
	return controller
}

func TestReservedManualExactFreshCallAndCertifiedReplay(t *testing.T) {
	db, raw := recoveryContractStore(t)
	h := harness(t, db)
	controller := reservedController(t, db, h)
	ctx := context.Background()
	in := reservedInput(1)
	var count int
	h.fetchHook = func(ctx context.Context) {
		if err := raw.QueryRowContext(ctx, `SELECT count(*) FROM security_enrichment_operations o
			JOIN security_enrichment_source_generations g ON g.active_operation_id=o.operation_id
			JOIN ingest_runs i ON o.run_id=i.id
			WHERE o.operation_id=? AND g.active_intent_id=? AND g.generation=1 AND o.head_sequence=2 AND i.result='running'`,
			in.OperationID, in.IntentID).Scan(&count); err != nil || count != 1 {
			t.Fatalf("fetch before exact fenced Begin, count=%d err=%v", count, err)
		}
		snapshot, ok := controller.Snapshot(in.OperationID)
		if !ok || snapshot.State != "calling" || snapshot.Advance || snapshot.Outcome != "" {
			t.Fatalf("reservation reported as result: %+v", snapshot)
		}
	}
	got, replay, err := controller.Call(ctx, in)
	if err != nil || replay || got.State != "resolved" || got.Outcome != "success" || !got.Advance || got.NextAfter == "" || h.clockCalls != 3 || h.uuidCalls != 1 || h.fetchCalls != 1 {
		t.Fatalf("fresh call %+v replay=%v err=%v", got, replay, err)
	}
	if err := raw.QueryRow(`SELECT count(*) FROM security_enrichment_release_certificates c
		JOIN security_enrichment_source_generations g USING (connector,generation)
		WHERE c.operation_id=? AND c.intent_id=? AND c.run_id=? AND c.terminal_sequence=4 AND c.kind='success'
		AND g.active_operation_id IS NULL AND g.active_intent_id IS NULL`, in.OperationID, in.IntentID, got.RunID).Scan(&count); err != nil || count != 1 {
		t.Fatalf("missing certified idle source, count=%d err=%v", count, err)
	}
	before := recoveryContractTables(t, raw)
	again, cached, err := controller.Call(ctx, in)
	if !cached || err != nil || got != again || h.fetchCalls != 1 || h.uuidCalls != 1 || h.clockCalls != 3 || before != recoveryContractTables(t, raw) {
		t.Fatalf("cached response did work: %+v %v", again, err)
	}
	for _, change := range []func(*ReservedManualRequest){
		func(x *ReservedManualRequest) { x.IntentID = manualOperationID(1020) },
		func(x *ReservedManualRequest) { x.ExpectedGeneration++ },
		func(x *ReservedManualRequest) { x.Request.Limit-- },
		func(x *ReservedManualRequest) { x.Request.Connector = "kev_feed" },
		func(x *ReservedManualRequest) { x.Request.After = "new" },
	} {
		bad := in
		change(&bad)
		if _, _, err := controller.Call(ctx, bad); !errors.Is(err, ErrManualConflict) {
			t.Fatalf("changed binding %+v accepted: %v", bad, err)
		}
	}
}

type lostReservation struct {
	ReservedRepository
	request store.SecurityEnrichmentReservationRequest
}

func (r *lostReservation) ReserveSecurityEnrichmentOperation(ctx context.Context, req store.SecurityEnrichmentReservationRequest) (store.SecurityEnrichmentReservationAcknowledgement, error) {
	r.request = req
	ack, err := r.ReservedRepository.ReserveSecurityEnrichmentOperation(ctx, req)
	if err == nil {
		err = errSyntheticStore
	}
	return ack, err
}

func TestReservedManualLostReservationAndMatchedRestartNeverGrantExecution(t *testing.T) {
	db, raw := recoveryContractStore(t)
	h := harness(t, db)
	lost := &lostReservation{ReservedRepository: db}
	c := reservedController(t, lost, h)
	ctx, in := context.Background(), reservedInput(2)
	first, cached, err := c.Call(ctx, in)
	if !errors.Is(err, ErrPending) || cached || first.State != "pending" || first.Advance || first.RunID != "" || strings.Contains(jsonValue(t, first), "PRIVATE") {
		t.Fatalf("lost Reserve resolved: %+v %v", first, err)
	}
	before := recoveryContractTables(t, raw)
	state, err := db.ReadSecurityEnrichmentReservation(ctx, lost.request)
	if err != nil || state.State != "matched" || !state.Acknowledgement.Journal.Replay {
		t.Fatalf("fixture did not lose a committed reservation: %+v %v", state, err)
	}
	restarted := reservedController(t, db, h)
	if _, ok := restarted.Snapshot(in.OperationID); ok {
		t.Fatal("restart restored a caller")
	}
	for _, controller := range []*ReservedManualController{c, restarted} {
		again, replay, err := controller.Call(ctx, in)
		if !errors.Is(err, ErrPending) || replay != (controller == c) || again != first {
			t.Fatalf("read or replay changed pending: %+v %v", again, err)
		}
		if _, _, err := controller.Call(ctx, reservedInput(3)); !errors.Is(err, ErrManualPendingSource) {
			t.Fatalf("lost source gate: %v", err)
		}
	}
	if h.uuidCalls+h.fetchCalls+h.clockCalls != 0 || before != recoveryContractTables(t, raw) {
		t.Fatal("read, new caller or replay acquired execution")
	}
}

func TestReservedManualRollbackNeverRetriesOrAdvances(t *testing.T) {
	for _, tc := range []struct {
		name, trigger            string
		head, runs, observations int
	}{
		{"reservation", "BEFORE INSERT ON security_enrichment_reservations", 0, 0, 0},
		{"checkpoint", "BEFORE INSERT ON security_enrichment_checkpoints WHEN NEW.stage='begin'", 1, 0, 0},
		{"begin", "BEFORE INSERT ON ingest_runs", 2, 0, 0},
		{"complete", "AFTER INSERT ON security_enrichment_observations", 3, 1, 0},
		{"terminal", "BEFORE INSERT ON security_enrichment_checkpoints WHEN NEW.stage='returned'", 3, 1, 1},
		{"release", "BEFORE UPDATE ON security_enrichment_source_generations WHEN NEW.active_operation_id IS NULL", 4, 1, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db, raw := recoveryContractStore(t)
			if _, err := raw.Exec("CREATE TRIGGER synthetic_stop " + tc.trigger + " BEGIN SELECT RAISE(ABORT,'PRIVATE-stop'); END"); err != nil {
				t.Fatal(err)
			}
			before := recoveryContractTables(t, raw)
			h := harness(t, db)
			probe := &reservedProbe{ReservedRepository: db}
			c := reservedController(t, probe, h)
			ctx, in := context.Background(), reservedInput(10)
			out, _, err := c.Call(ctx, in)
			if !errors.Is(err, ErrPending) || out.Advance || out.Outcome != "pending" || out.NextAfter != "" {
				t.Fatalf("rollback published result: %+v %v", out, err)
			}
			var head, runs, observed, active, certificates int
			if err := raw.QueryRow(`SELECT
				coalesce((SELECT head_sequence FROM security_enrichment_operations WHERE operation_id=?),0),
				(SELECT count(*) FROM ingest_runs WHERE connector='epss_feed'),
				(SELECT count(*) FROM security_enrichment_observations),
				(SELECT count(*) FROM security_enrichment_source_generations WHERE active_operation_id=?),
				(SELECT count(*) FROM security_enrichment_release_certificates)`, in.OperationID, in.OperationID).Scan(&head, &runs, &observed, &active, &certificates); err != nil {
				t.Fatal(err)
			}
			after := recoveryContractTables(t, raw)
			if head != tc.head || runs != tc.runs || observed != tc.observations || certificates != 0 || (active == 1) != (head > 0) || (head == 0 && before != after) {
				t.Fatalf("partial rollback head=%d runs=%d observations=%d active=%d certificates=%d", head, runs, observed, active, certificates)
			}
			calls := len(probe.steps)
			again, replay, err := c.Call(ctx, in)
			if !errors.Is(err, ErrPending) || !replay || again != out || len(probe.steps) != calls || after != recoveryContractTables(t, raw) {
				t.Fatal("retried after rollback")
			}
		})
	}
}

func TestReservedManualConcurrentIndependentConnectionsAtMostOneFreshCall(t *testing.T) {
	path := filepath.Join(t.TempDir(), "reserved-race.sqlite")
	ctx := context.Background()
	start := make(chan struct{})
	type response struct {
		out ReservedManualOperation
		err error
	}
	results := make(chan response, 2)
	var databases []*store.Store
	for i := range 2 {
		db, err := store.NewWithPath(path)
		if err != nil {
			t.Fatal(err)
		}
		databases = append(databases, db)
		t.Cleanup(func() {
			if err := db.Close(); err != nil {
				t.Error(err)
			}
		})
		c := reservedController(t, db, harness(t, db))
		go func() {
			<-start
			out, _, err := c.Call(ctx, reservedInput(20+i))
			results <- response{out: out, err: err}
		}()
	}
	close(start)
	resolved := 0
	for range 2 {
		got := <-results
		if got.err == nil && got.out.Outcome == "exhausted" {
			resolved++
		} else if !errors.Is(got.err, ErrPending) || got.out.Advance || got.out.RunID != "" {
			t.Fatalf("unexpected competing outcome %+v", got)
		}
	}
	heads := 0
	for i, db := range databases {
		op, err := db.InspectSecurityEnrichmentOperation(ctx, reservedInput(20+i).OperationID)
		if err != nil {
			t.Fatal(err)
		}
		if op.State == "valid" {
			heads++
		}
	}
	if resolved > heads || heads > 1 {
		t.Fatalf("duplicate generation: resolved=%d committed=%d", resolved, heads)
	}
}

func TestReservedManualNoRunHistoryCapGuardAndIndependentSource(t *testing.T) {
	db, raw := recoveryContractStore(t)
	h := harness(t, db)
	h.service.Fetcher = fetchFunc(func(_ context.Context, source string) ([]byte, error) {
		if source != "kev" {
			t.Fatal("incorrect source")
		}
		h.fetchCalls++
		return []byte(`{"catalogVersion":"synthetic.1","dateReleased":"2026-11-10T00:00:00Z","count":1,"vulnerabilities":[{"cveID":"CVE-2026-1234","dateAdded":"2026-11-09"}]}`), nil
	})
	c := reservedController(t, db, h)
	ctx := context.Background()
	for i := range 4 {
		in := reservedInput(30 + i)
		in.ExpectedGeneration, in.Request.After = int64(i), "zzzz"
		out, _, err := c.Call(ctx, in)
		if err != nil || out.State != "resolved" || !out.Exhausted || out.RunID != "" || out.NextAfter != in.Request.After || h.clockCalls+h.fetchCalls+h.uuidCalls != 0 {
			t.Fatalf("generation %d no-run: %+v %v", i+1, out, err)
		}
	}
	before := recoveryContractTables(t, raw)
	over := reservedInput(34)
	over.ExpectedGeneration = 4
	if out, _, err := c.Call(ctx, over); !errors.Is(err, ErrPending) || out.RunID != "" || out.Advance || h.clockCalls+h.fetchCalls+h.uuidCalls != 0 {
		t.Fatalf("H+1 admitted: %+v %v", out, err)
	}
	if _, err := db.StartIngestRun(ctx, "epss_feed", "synthetic", h.times[0]); err == nil || before != recoveryContractTables(t, raw) {
		t.Fatal("certified idle bypassed legacy guard or history cap")
	}
	other := reservedInput(35)
	other.Request.Connector = "kev_feed"
	out, _, err := c.Call(ctx, other)
	if err != nil || out.Outcome != "success" || h.fetchCalls != 1 || h.uuidCalls != 1 || h.clockCalls != 3 {
		t.Fatalf("independent source blocked: %+v %v", out, err)
	}
	var count int
	if err := raw.QueryRow("SELECT count(*) FROM security_enrichment_release_certificates WHERE kind='no_run' AND run_id IS NULL AND terminal_sequence=2").Scan(&count); err != nil || count != 4 {
		t.Fatalf("no-run certificates=%d err=%v", count, err)
	}
}

func TestReservedManualNoDefaultAdoptionAndBoundedAdmission(t *testing.T) {
	db, raw := recoveryContractStore(t)
	h := harness(t, db)
	ctx := context.Background()
	probe := &reservedProbe{ReservedRepository: db}
	c := reservedController(t, probe, h)
	in := reservedInput(40)
	before := recoveryContractTables(t, raw)
	var nilRepo *reservedProbe
	if _, err := NewReservedManualController(nilRepo, h.service.Fetcher, h.service.Clock, h.service.NewUUID); !errors.Is(err, ErrManualInvalid) {
		t.Fatal("typed nil repository accepted")
	}
	for _, change := range []func(*ReservedManualRequest){
		func(x *ReservedManualRequest) { x.Request.After = strings.Repeat("z", 129) },
		func(x *ReservedManualRequest) { x.Request.Limit = 201 },
		func(x *ReservedManualRequest) { x.IntentID = "" },
		func(x *ReservedManualRequest) { x.ExpectedGeneration = -1 },
		func(x *ReservedManualRequest) { x.ExpectedGeneration = math.MaxInt64 },
	} {
		bad := in
		change(&bad)
		if _, _, err := c.Call(ctx, bad); !errors.Is(err, ErrManualInvalid) {
			t.Fatalf("invalid request accepted: %+v %v", bad, err)
		}
	}
	canceled, stop := context.WithCancel(ctx)
	stop()
	if _, _, err := c.Call(canceled, in); !errors.Is(err, context.Canceled) || len(probe.steps) != 0 || len(c.manual.operations) != 0 || before != recoveryContractTables(t, raw) {
		t.Fatal("invalid/canceled input reached dependencies or consumed retention")
	}
	legacy, err := NewManualController(h.service)
	if err != nil {
		t.Fatal(err)
	}
	out, _, err := legacy.Call(ctx, in.OperationID, in.Request)
	if err != nil || out.Result.Outcome != "success" || h.repo.calls["begin"] != 1 || h.repo.calls["complete"] != 1 {
		t.Fatalf("ordinary controller changed: %+v %v", out, err)
	}
	var count int
	if err := raw.QueryRow("SELECT count(*) FROM security_enrichment_source_generations").Scan(&count); err != nil || count != 0 {
		t.Fatalf("default adopted source, count=%d err=%v", count, err)
	}
	before = recoveryContractTables(t, raw)
	if out, _, err := c.Call(ctx, in); !errors.Is(err, ErrPending) || out.RunID != "" || len(probe.steps) != 1 || before != recoveryContractTables(t, raw) {
		t.Fatalf("adopted unbound legacy evidence: %+v %v", out, err)
	}
}

func TestReservedManualCapacityBusyAndPrivateSnapshot(t *testing.T) {
	db := contractStore(t, true)
	h := harness(t, db)
	c := reservedController(t, db, h)
	ctx, in := context.Background(), reservedInput(50)
	// The real Store permits fewer than 16 generations. Seed 15 retained
	// terminals solely to exercise the independent in-process capacity.
	for i := 1; i < manualMaxRecords; i++ {
		id := manualOperationID(100 + i)
		c.manual.operations[id] = &manualRecord{operation: ManualOperation{OperationID: id, State: "resolved"}}
	}
	h.fetchHook = func(ctx context.Context) {
		if out, replay, err := c.Call(ctx, in); !replay || !errors.Is(err, ErrManualBusy) || out.State != "calling" {
			t.Fatalf("calling replay: %+v %v", out, err)
		}
		if _, _, err := c.Call(ctx, reservedInput(51)); !errors.Is(err, ErrManualBusy) {
			t.Fatalf("second call during fetch: %v", err)
		}
	}
	out, _, err := c.Call(ctx, in)
	if err != nil || !out.Advance || len(c.manual.operations) != 16 {
		t.Fatalf("sixteenth record: %+v %v", out, err)
	}
	if _, _, err := c.Call(ctx, reservedInput(51)); !errors.Is(err, ErrManualCapacity) {
		t.Fatalf("terminal evicted at capacity: %v", err)
	}
	again, replay, err := c.Call(ctx, in)
	if !replay || err != nil || again != out || h.fetchCalls != 1 {
		t.Fatalf("replay at capacity: %+v %v", again, err)
	}
	body := jsonValue(t, out)
	for _, secret := range []string{in.IntentID, "Pending", "CVE-", "Prepared", "Digest", "Receipt", "sha256:", "synthetic-contract"} {
		if len(body) > 1024 || strings.Contains(body, secret) {
			t.Fatalf("unbounded or private response %q", body)
		}
	}
}

func TestReservedManualInvalidFinishStaysPendingWithoutNewClock(t *testing.T) {
	db := contractStore(t, true)
	h := harness(t, db)
	h.times[2] = h.times[0].Add(-time.Second)
	p := &reservedProbe{ReservedRepository: db}
	c := reservedController(t, p, h)
	in := reservedInput(60)
	ctx := context.Background()
	out, _, err := c.Call(ctx, in)
	if !errors.Is(err, ErrPending) || out.Code != "invalid_clock" || out.Advance || h.clockCalls != 3 || h.uuidCalls != 1 || h.fetchCalls != 1 || strings.Join(p.steps, ",") != "reserve,query,append-begin,apply-begin,append-returned" {
		t.Fatalf("invalid finish released, retried or advanced: %+v %v %v", out, err, p.steps)
	}
	if _, _, err := c.Call(ctx, reservedInput(61)); !errors.Is(err, ErrManualPendingSource) {
		t.Fatalf("pending source released: %v", err)
	}
}
