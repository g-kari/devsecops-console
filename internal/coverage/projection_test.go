package coverage

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/model"
)

var cutoff = time.Date(2026, time.December, 8, 18, 0, 0, 0, time.UTC)

func TestProjectInventoryBoundary(t *testing.T) {
	for _, tt := range []struct {
		name         string
		inventory    *Inventory
		wantState    InventoryState
		wantDenom    *int
		wantExplicit *int
		wantKeys     []string
	}{
		{"unavailable", nil, InventoryUnavailable, nil, nil, nil},
		{"known empty", &Inventory{}, InventoryKnownEmpty, new(0), new(0), nil},
		{"explicit sorted unique", &Inventory{Revision: 7, ExplicitScopes: []string{"Acme/Zeta", "Acme/Alpha", "Acme/Alpha"}}, InventoryExplicitOnly, new(2), new(2), []string{"acme/alpha", "acme/zeta"}},
		{"unresolved owner with explicit subtotal", &Inventory{ExplicitScopes: []string{"Acme/Alpha"}, HasOwnerWideScopes: true}, InventoryOwnerScopeOpen, nil, new(1), []string{"acme/alpha"}},
		{"owner only is not known empty", &Inventory{HasOwnerWideScopes: true}, InventoryOwnerScopeOpen, nil, new(0), nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			history := AttemptHistory{Runs: []model.IngestRun{doneRun(1, "Acme", -3, model.IngestResultSuccess, model.IngestCoverageFull), doneRun(2, "Acme/Excluded", -2, model.IngestResultSuccess, model.IngestCoverageFull)}}
			got, err := Project(tt.inventory, &history, cutoff)
			if err != nil {
				t.Fatalf("Project(%+v): %v", tt.inventory, err)
			}
			if got.InventoryState != tt.wantState || !sameCount(got.ConfiguredScopes, tt.wantDenom) || !sameCount(got.ExplicitScopes, tt.wantExplicit) {
				t.Fatalf("Project(%+v) = %s, %v, %v; want %s, %v, %v", tt.inventory, got.InventoryState, count(got.ConfiguredScopes), count(got.ExplicitScopes), tt.wantState, count(tt.wantDenom), count(tt.wantExplicit))
			}
			if tt.inventory == nil && got.ConfigRevision != nil || tt.inventory != nil && (got.ConfigRevision == nil || *got.ConfigRevision != tt.inventory.Revision) {
				t.Fatalf("Project(%+v) has incorrect revision %v", tt.inventory, got.ConfigRevision)
			}
			var keys []string
			for _, row := range got.Repositories {
				keys = append(keys, row.Key)
				if row.AttemptState != AttemptNotRecorded || row.LatestAttempt != nil {
					t.Fatalf("%+v was given credit for an owner-wide or out-of-inventory receipt", row)
				}
			}
			if !slices.Equal(keys, tt.wantKeys) || got.Repositories == nil || got.CoverageRate != nil || got.VerifiedScannedScopes != nil {
				t.Fatalf("Project(%+v) repositories %v; want %v, with unverified coverage", tt.inventory, got.Repositories, tt.wantKeys)
			}
		})
	}
}

func TestProjectUsesNewestExactAttemptWithoutCreditingFutureOutcome(t *testing.T) {
	const scope = "Acme/App"
	const success = model.IngestResultSuccess
	const full = model.IngestCoverageFull
	const unknown = model.IngestCoverageUnknown
	const partial = model.IngestCoveragePartial
	olderFull := doneRun(1, scope, -8, success, full)
	wrongConnector := doneRun(2, scope, -2, success, full)
	wrongConnector.Connector = "github_security"
	futureFinish := doneRun(3, scope, -1, success, full)
	futureFinish.FinishedAt = new(cutoff.Add(time.Nanosecond))
	lastRunning := model.IngestRun{ID: receiptID(4), Connector: "dependabot", Scope: scope, StartedAt: cutoff, Result: model.IngestResultRunning, Coverage: unknown}
	futureRunning := lastRunning
	futureRunning.ID, futureRunning.StartedAt = receiptID(5), cutoff.Add(time.Nanosecond)

	for _, tt := range []struct {
		name, wantID string
		history      *AttemptHistory
		want         AttemptState
	}{
		{"history unavailable does not assert no receipt", "", nil, AttemptHistoryUnavailable},
		{"available empty history", "", &AttemptHistory{}, AttemptNotRecorded},
		{"scope and connector must match", "", &AttemptHistory{Runs: []model.IngestRun{doneRun(6, "acme/app", -3, success, full), doneRun(7, "Acme/Other", -4, success, full), doneRun(8, "Acme", -3, success, full), wrongConnector}}, AttemptNotRecorded},
		{"success with no findings input", olderFull.ID, &AttemptHistory{Runs: []model.IngestRun{olderFull}}, AttemptRecordedFull},
		{"success with unknown coverage", receiptID(9), &AttemptHistory{Runs: []model.IngestRun{doneRun(9, scope, -3, success, unknown), olderFull}}, AttemptRecordedSuccess},
		{"partial supersedes older full", receiptID(10), &AttemptHistory{Runs: []model.IngestRun{olderFull, doneRun(10, scope, -2, model.IngestResultPartial, partial)}}, AttemptRecordedPartial},
		{"failure supersedes older full", receiptID(11), &AttemptHistory{Runs: []model.IngestRun{doneRun(11, scope, -2, model.IngestResultFailed, unknown), olderFull}}, AttemptRecordedFailure},
		{"running at cutoff supersedes older full", lastRunning.ID, &AttemptHistory{Runs: []model.IngestRun{olderFull, lastRunning}}, AttemptRecordedRunning},
		{"same start time uses stable id tie break", receiptID(13), &AttemptHistory{Runs: []model.IngestRun{doneRun(13, scope, -3, model.IngestResultFailed, unknown), doneRun(12, scope, -3, success, full)}}, AttemptRecordedFailure},
		{"completion exactly at cutoff accepted", receiptID(14), &AttemptHistory{Runs: []model.IngestRun{doneRun(14, scope, -1, success, full)}}, AttemptRecordedFull},
		{"past start future completion cannot revive old full", futureFinish.ID, &AttemptHistory{Runs: []model.IngestRun{futureFinish, olderFull}}, AttemptRecordedFuture},
		{"future running retained as unknown rather than no receipt", futureRunning.ID, &AttemptHistory{Runs: []model.IngestRun{futureRunning}}, AttemptRecordedFuture},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, err := Project(&Inventory{ExplicitScopes: []string{scope}}, tt.history, cutoff)
			if err != nil || len(got.Repositories) != 1 {
				t.Fatalf("Project(history=%+v) = %+v, %v; want one row", tt.history, got, err)
			}
			row := got.Repositories[0]
			if row.AttemptState != tt.want || (row.LatestAttempt == nil) != (tt.wantID == "") || (row.LatestAttempt != nil && row.LatestAttempt.ID != tt.wantID) {
				t.Fatalf("Project(history=%+v) row = %+v; want %s with ID %q", tt.history, row, tt.want, tt.wantID)
			}
			if attempt := row.LatestAttempt; attempt != nil {
				if attempt.Future != (tt.want == AttemptRecordedFuture) || (attempt.Future && (attempt.Result != "unknown" || attempt.Coverage != unknown)) {
					t.Fatalf("Project(history=%+v) attempt = %+v; want future iff %s, without result/coverage credit", tt.history, attempt, AttemptRecordedFuture)
				}
			}
			if row.ExactScope != scope || got.CoverageRate != nil || got.VerifiedScannedScopes != nil {
				t.Fatalf("Project(history=%+v) = %+v; want exact scope %q and null verified coverage", tt.history, got, scope)
			}
		})
	}
}

func TestProjectAmbiguousCaseCannotCreditEitherSpelling(t *testing.T) {
	got, err := Project(&Inventory{ExplicitScopes: []string{"Acme/App", "acme/app", "Acme/App"}}, &AttemptHistory{Runs: []model.IngestRun{
		doneRun(1, "Acme/App", -5, model.IngestResultSuccess, model.IngestCoverageFull),
		doneRun(2, "acme/app", -3, model.IngestResultSuccess, model.IngestCoverageFull),
	}}, cutoff)
	if err != nil || !sameCount(got.ConfiguredScopes, new(1)) || len(got.Repositories) != 1 {
		t.Fatalf("case variants Project() = %+v, %v; want one configured repository", got, err)
	}
	row := got.Repositories[0]
	if row.AttemptState != AttemptAmbiguousScope || row.LatestAttempt != nil || row.ExactScope != "" {
		t.Fatalf("case variants Project() row = %+v; want ambiguous scope without credit", row)
	}
}

func TestProjectNeverSerializesRawReceiptFieldsOrVerifiedCoverage(t *testing.T) {
	// The recorded full receipt may have been created without fetching alerts.
	run := doneRun(1, "Acme/App", -3, model.IngestResultSuccess, model.IngestCoverageFull)
	run.Error, run.Cursor = "synthetic-raw-error", "synthetic-raw-cursor"
	got, err := Project(&Inventory{ExplicitScopes: []string{run.Scope}}, &AttemptHistory{Runs: []model.IngestRun{run}}, cutoff)
	if err != nil {
		t.Fatal(err)
	}
	buf, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	body := string(buf)
	for _, required := range []string{`"attempt_state":"recorded_full"`, `"configured_scopes":1`, `"verified_scanned_scopes":null`, `"coverage_rate":null`} {
		if !strings.Contains(body, required) {
			t.Errorf("projection JSON %s does not include %s", body, required)
		}
	}
	if strings.Contains(body, "synthetic-raw-") {
		t.Errorf("projection JSON %s exposed a raw receipt payload", body)
	}
	*run.FinishedAt = cutoff
	if got.Repositories[0].LatestAttempt.FinishedAt.Equal(cutoff) {
		t.Error("projection timestamp changed after source receipt mutation; want detached metadata")
	}
}

func TestProjectRejectsMalformedMatchingReceiptOrInput(t *testing.T) {
	run := doneRun(1, "Acme/App", -3, model.IngestResultSuccess, model.IngestCoverageFull)
	run.FinishedAt = nil
	for _, tt := range []struct {
		name      string
		inventory *Inventory
		history   *AttemptHistory
		asOf      time.Time
	}{
		{"owner in explicit input", &Inventory{ExplicitScopes: []string{"Acme"}}, nil, cutoff},
		{"missing cutoff", nil, nil, time.Time{}},
		{"terminal run without completion", &Inventory{ExplicitScopes: []string{run.Scope}}, &AttemptHistory{Runs: []model.IngestRun{run}}, cutoff},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got, err := Project(tt.inventory, tt.history, tt.asOf); err == nil {
				t.Fatalf("Project(%+v, %+v, %v) = %+v, nil; want error", tt.inventory, tt.history, tt.asOf, got)
			}
		})
	}
}

func TestProjectValidatesReceiptIdentityAndTimeWithoutEchoingValues(t *testing.T) {
	const scope = "PrivateOwner/PrivateRepo"
	const badID = "synthetic-retained-private-id"
	for _, tt := range []struct {
		name   string
		change func(*model.IngestRun)
	}{
		{"non-UUID", func(run *model.IngestRun) { run.ID = badID }},
		{"noncanonical uppercase UUID", func(run *model.IngestRun) { run.ID = strings.ToUpper(receiptID(10)) }},
		{"start year below range", func(run *model.IngestRun) { run.StartedAt = time.Date(0, 12, 31, 23, 59, 59, 0, time.UTC) }},
		{"finish year above range", func(run *model.IngestRun) { run.FinishedAt = new(time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)) }},
		{"finish UTC year above range", func(run *model.IngestRun) {
			run.FinishedAt = new(time.Date(9999, 12, 31, 23, 0, 0, 0, time.FixedZone("west", -3600)))
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			run := doneRun(1, scope, -3, model.IngestResultSuccess, model.IngestCoverageFull)
			tt.change(&run)
			_, err := Project(&Inventory{ExplicitScopes: []string{scope}}, &AttemptHistory{Runs: []model.IngestRun{run}}, cutoff)
			if err == nil || strings.Contains(err.Error(), scope) || strings.Contains(err.Error(), run.ID) {
				t.Fatalf("malformed matching receipt must be rejected without echoing its identity: %v", err)
			}
		})
	}
}

func TestProjectCutoffYearBounds(t *testing.T) {
	for _, tt := range []struct {
		year    int
		wantErr bool
	}{{0, true}, {1, false}, {9999, false}, {10000, true}} {
		asOf := time.Date(tt.year, 2, 1, 0, 0, 0, 0, time.UTC)
		if _, err := Project(nil, nil, asOf); (err != nil) != tt.wantErr {
			t.Errorf("Project(asOf=%v) error = %v; want error presence %t", asOf, err, tt.wantErr)
		}
	}
}

func doneRun(id int, scope string, startMinutes int, result, coverage string) model.IngestRun {
	start := cutoff.Add(time.Duration(startMinutes) * time.Minute)
	return model.IngestRun{ID: receiptID(id), Connector: "dependabot", Scope: scope, StartedAt: start, FinishedAt: new(start.Add(time.Minute)), Result: result, Coverage: coverage}
}

func receiptID(id int) string {
	return fmt.Sprintf("00000000-0000-4000-8000-%012x", id)
}

func sameCount(a, b *int) bool {
	return a == nil && b == nil || a != nil && b != nil && *a == *b
}

func count(n *int) any {
	if n == nil {
		return nil
	}
	return *n
}

func TestInvalidScopeDoesNotExposeInput(t *testing.T) {
	for _, scope := range []string{"no-slash-private", "owner/private@value", "owner/ private-value", "owner/.."} {
		_, err := Project(&Inventory{ExplicitScopes: []string{scope}}, nil, time.Date(2026, 12, 9, 0, 0, 0, 0, time.UTC))
		if err == nil || strings.Contains(err.Error(), scope) {
			t.Fatal("invalid scope must be rejected without echoing input")
		}
	}
}
