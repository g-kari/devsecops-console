package trivyingest_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/model"
	"github.com/g-kari/dependabot-alert-notice/internal/store"
	"github.com/g-kari/dependabot-alert-notice/internal/trivyartifact"
	"github.com/g-kari/dependabot-alert-notice/internal/trivyingest"
)

const (
	scope       = "fixture:ci:primary"
	fsReport    = `{"SchemaVersion":2,"ArtifactType":"filesystem","ArtifactName":"display-path","Results":[{"Target":"package-lock.json","Class":"lang-pkgs","Type":"npm","Vulnerabilities":[{"VulnerabilityID":"TEST-1","PkgName":"fixture","InstalledVersion":"1.0","Status":"fixed","Severity":"HIGH"}]}]}`
	imageReport = `{"SchemaVersion":2,"ArtifactType":"container_image","ArtifactName":"display-tag","Metadata":{"ImageID":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},"Results":[{"Target":"lib","Class":"os-pkgs","Type":"alpine","Vulnerabilities":[{"VulnerabilityID":"TEST-1","PkgName":"fixture","InstalledVersion":"1.0","Severity":"HIGH"}]}]}`
	emptyReport = `{"SchemaVersion":2,"ArtifactType":"filesystem","ArtifactName":"display-path","Results":[]}`
)

func expectation(report []byte, run int64) trivyartifact.Expected {
	at := time.Date(2026, 12, 8, 18, 0, 0, 0, time.UTC)
	return trivyartifact.Expected{
		Identity: trivyartifact.Identity{Repository: "fixture/console", Commit: strings.Repeat("ab", 20),
			WorkflowID: 11, RunID: run, RunAttempt: 2, ArtifactID: 15, Target: "linux-amd64", ScannerVersion: "v0.68.1"},
		ReportSHA256: sha256.Sum256(report), ScanOutcome: trivyartifact.OutcomeSuccess,
		ExportOutcome: trivyartifact.OutcomeSuccess, RetrievalOutcome: trivyartifact.OutcomeSuccess,
		RunStartedAt: at, ObservedAt: at.Add(time.Minute), ArtifactCreatedAt: at.Add(3 * time.Minute),
		CheckedAt: at.Add(4 * time.Minute), MaxAge: time.Hour,
	}
}

func sidecar(t *testing.T, e trivyartifact.Expected) []byte {
	t.Helper()
	data, err := json.Marshal(struct {
		trivyartifact.Identity
		Version      string `json:"version"`
		Source       string `json:"source"`
		ReportSchema int    `json:"report_schema"`
		ScanStatus   string `json:"scan_status"`
		ExportStatus string `json:"export_status"`
		Digest       string `json:"report_sha256"`
		ObservedAt   string `json:"observed_at"`
		ExportedAt   string `json:"exported_at"`
	}{e.Identity, trivyartifact.ManifestVersion, trivyartifact.Source, trivyartifact.ReportSchemaVersion,
		"success", "success", hex.EncodeToString(e.ReportSHA256[:]), e.ObservedAt.Format(time.RFC3339),
		e.ObservedAt.Add(time.Minute).Format(time.RFC3339)})
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestPrepareTrivyCIUsesVerifiedProvenanceAndPartialCoverage(t *testing.T) {
	for _, tc := range []struct {
		name, report, assetType string
	}{{"filesystem", fsReport, "filesystem"}, {"image", imageReport, "container_image"}} {
		t.Run(tc.name, func(t *testing.T) {
			report := []byte(tc.report)
			e := expectation(report, 12)
			run, findings, err := trivyingest.Prepare(scope, e, sidecar(t, e), report)
			if err != nil {
				t.Fatal(err)
			}
			if len(findings) != 1 || run.ID == "" || run.Scope != scope || run.Connector != "trivy" ||
				run.Coverage != model.IngestCoveragePartial || run.Result != model.IngestResultSuccess ||
				!run.StartedAt.Equal(e.ObservedAt) || run.FinishedAt == nil || !run.FinishedAt.Equal(e.ObservedAt) ||
				run.Cursor != "sha256:"+hex.EncodeToString(e.ReportSHA256[:]) {
				t.Fatalf("incorrect prepared run or finding count: %+v, %d", run, len(findings))
			}
			item := findings[0]
			if item.Asset.Type != tc.assetType || item.Asset.Account != scope || item.Observation.IngestRunID != run.ID ||
				!item.Observation.ObservedAt.Equal(e.ObservedAt) || item.Finding.SourceStatus != model.SourceStatusActive {
				t.Fatalf("unexpected trust or lifecycle mapping: %+v", item)
			}
			e.CheckedAt = e.CheckedAt.Add(time.Minute)
			replay, _, err := trivyingest.Prepare(scope, e, sidecar(t, e), report)
			if err != nil || replay.ID != run.ID {
				t.Fatalf("same artifact produced a different replay identity: %v", err)
			}
			distinct, _, err := trivyingest.Prepare("fixture:ci:other", e, sidecar(t, e), report)
			if err != nil || distinct.ID == run.ID {
				t.Fatalf("different trusted scope shared the run ID: %v", err)
			}
		})
	}
}

func TestPrepareTrivyCIRejectsInvalidEvidenceWithoutBatch(t *testing.T) {
	for _, tc := range []struct {
		name, scope string
		mutate      func(*trivyartifact.Expected, *[]byte, *[]byte)
		want        error
	}{
		{"scan failed", scope, func(e *trivyartifact.Expected, _, _ *[]byte) { e.ScanOutcome = trivyartifact.OutcomeFailed }, trivyartifact.ErrSource},
		{"export unknown", scope, func(e *trivyartifact.Expected, _, _ *[]byte) { e.ExportOutcome = trivyartifact.OutcomeUnknown }, trivyartifact.ErrSource},
		{"retrieval denied", scope, func(e *trivyartifact.Expected, _, _ *[]byte) {
			e.RetrievalOutcome = trivyartifact.OutcomePermissionDenied
		}, trivyartifact.ErrSource},
		{"manifest missing", scope, func(_ *trivyartifact.Expected, sidecar, _ *[]byte) { *sidecar = nil }, trivyartifact.ErrManifest},
		{"new bytes under old digest", scope, func(_ *trivyartifact.Expected, _, report *[]byte) { *report = append(*report, '\n') }, trivyartifact.ErrMismatch},
		{"stale run", scope, func(e *trivyartifact.Expected, _, _ *[]byte) { e.CheckedAt = e.CheckedAt.Add(2 * time.Hour) }, trivyartifact.ErrStale},
		{"blank scope", "", nil, nil},
		{"padded scope", " " + scope, nil, nil},
		{"oversize scope", strings.Repeat("x", 257), nil, nil},
		{"control in scope", scope + "\x00", nil, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			report := []byte(fsReport)
			e := expectation(report, 12)
			m := sidecar(t, e)
			if tc.mutate != nil {
				tc.mutate(&e, &m, &report)
			}
			run, findings, err := trivyingest.Prepare(tc.scope, e, m, report)
			if err == nil || (tc.want != nil && !errors.Is(err, tc.want)) || run.ID != "" || findings != nil {
				t.Fatalf("failure must not become an importable batch: run=%+v findings=%d error=%v", run, len(findings), err)
			}
		})
	}
	t.Run("report passes envelope but not finding normalization", func(t *testing.T) {
		report := []byte(strings.Replace(fsReport, `"PkgName":"fixture"`, `"PkgName":""`, 1))
		e := expectation(report, 12)
		m := sidecar(t, e)
		if _, err := trivyartifact.Verify(e, m, report); err != nil {
			t.Fatal("test needs a valid envelope:", err)
		}
		run, findings, err := trivyingest.Prepare(scope, e, m, report)
		if err == nil || run.ID != "" || findings != nil {
			t.Fatalf("invalid finding became importable: %+v %d %v", run, len(findings), err)
		}
	})
}

func TestPreparedTrivyCIStoreReplayConflictAndNoFalseClosure(t *testing.T) {
	ctx := context.Background()
	db, err := store.NewWithPath(filepath.Join(t.TempDir(), "fixture.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Error(err)
		}
	})
	prepare := func(s string, n int64) (model.IngestRun, []model.SecurityFinding) {
		t.Helper()
		bytes := []byte(s)
		e := expectation(bytes, n)
		run, items, err := trivyingest.Prepare(scope, e, sidecar(t, e), bytes)
		if err != nil {
			t.Fatal(err)
		}
		return run, items
	}
	run, items := prepare(fsReport, 12)
	first, err := db.ImportSecurityFindings(ctx, run, items)
	if err != nil || first.Replay || first.Findings != 1 {
		t.Fatalf("first import: %+v, %v", first, err)
	}
	replay, err := db.ImportSecurityFindings(ctx, run, items)
	if err != nil || !replay.Replay || replay.Observations != 1 {
		t.Fatalf("same artifact replay: %+v, %v", replay, err)
	}
	changed, changedItems := prepare(fsReport+"\n", 12)
	if changed.ID != run.ID || changed.Cursor == run.Cursor {
		t.Fatal("changed bytes under the same trusted identity must retain the same run ID and a different digest")
	}
	if _, err := db.ImportSecurityFindings(ctx, changed, changedItems); !errors.Is(err, store.ErrIngestConflict) {
		t.Fatalf("import of different bytes under the same identity: %v", err)
	}
	empty, noFindings := prepare(emptyReport, 13)
	if empty.ID == run.ID || empty.Coverage != model.IngestCoveragePartial || len(noFindings) != 0 {
		t.Fatal("empty verified report did not remain an independent partial import")
	}
	if result, err := db.ImportSecurityFindings(ctx, empty, noFindings); err != nil || result.Findings != 0 || result.Replay {
		t.Fatalf("empty partial import: %+v, %v", result, err)
	}
	findings, err := db.QueryFindings(ctx)
	if err != nil || len(findings) != 1 || findings[0].SourceStatus != model.SourceStatusActive {
		t.Fatalf("empty import altered previous finding: %+v %v", findings, err)
	}
	runs, err := db.QueryIngestRuns(ctx)
	if err != nil || len(runs) != 2 {
		t.Fatalf("expected two stored runs: %d %v", len(runs), err)
	}
	obs, err := db.QueryObservations(ctx, items[0].Finding.ID)
	if err != nil || len(obs) != 1 {
		t.Fatalf("expected one stored observation: %d %v", len(obs), err)
	}
}
