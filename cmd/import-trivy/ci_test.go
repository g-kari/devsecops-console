package main

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/model"
	"github.com/g-kari/dependabot-alert-notice/internal/store"
)

const ciScope = "fixture:ci:primary"

// Positions of the values returned by ciArgs.
const (
	reportArg   = 1
	scopeArg    = 3
	manifestArg = 5
	expectedArg = 7
)

func ciArgs(name string) []string {
	base := filepath.Join("testdata", "ci", name)
	report := base + ".json"
	if name == "image" {
		report = filepath.Join("..", "..", "internal", "adapter", "testdata", "trivy-v2-synthetic.json")
	}
	return []string{"--input", report, "--scope", ciScope, "--ci-manifest", base + ".manifest.json", "--ci-expected", base + ".expected.json"}
}

func readFixture(t *testing.T, path string) string {
	t.Helper()
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(body)
}

func changedFixture(t *testing.T, path, old, replacement string) string {
	t.Helper()
	body := readFixture(t, path)
	if !strings.Contains(body, old) {
		t.Fatalf("fixture %s lacks %q", path, old)
	}
	dest := filepath.Join(t.TempDir(), filepath.Base(path))
	if err := os.WriteFile(dest, []byte(strings.Replace(body, old, replacement, 1)), 0600); err != nil {
		t.Fatal(err)
	}
	return dest
}

func TestTrivyCIImportRetainsProvenanceAndActiveFindings(t *testing.T) {
	db := filepath.Join(t.TempDir(), "synthetic.db")
	success := func(args []string) commandOutput {
		t.Helper()
		code, out, stderr := execute(t, args, "")
		if code != 0 || stderr != "" || strings.Contains(out, "fixture") {
			t.Fatalf("import %v: code=%d stdout=%q stderr=%q", args, code, out, stderr)
		}
		return decodeOutput(t, out)
	}
	var imported []commandOutput
	for i, name := range []string{"filesystem", "image", "empty"} {
		args := ciArgs(name)
		dry := success(append(args, "--dry-run", "--db", db))
		if i == 0 {
			assertNoFile(t, db)
		}
		other := ciArgs(name)
		other[scopeArg] = "fixture:ci:other"
		if success(append(other, "--dry-run")).RunID == dry.RunID {
			t.Fatalf("%s: run ID was shared across scopes", name)
		}
		if name == "empty" {
			// A failed or partial retrieval must not commit a run or close earlier findings.
			for _, status := range []string{"failed", "partial"} {
				incomplete := ciArgs(name)
				incomplete[expectedArg] = changedFixture(t, incomplete[expectedArg], `"retrieval_status": "success"`, fmt.Sprintf(`"retrieval_status": %q`, status))
				if code, out, _ := execute(t, append(incomplete, "--db", db), ""); code != 1 || out != "" {
					t.Fatalf("%s retrieval: code=%d stdout=%q", status, code, out)
				}
			}
		}
		args = append(args, "--db", db)
		first, replay := success(args), success(args)
		want := 1
		if name == "empty" {
			want = 0
		}
		if !dry.DryRun || dry.Replay || first.DryRun || first.Replay || !replay.Replay ||
			dry.RunID == "" || dry.RunID != first.RunID || replay.RunID != first.RunID ||
			first.Findings != want || first.Observations != want || dry.Findings != want || dry.Observations != want {
			t.Fatalf("%s: dry=%+v first=%+v replay=%+v", name, dry, first, replay)
		}
		imported = append(imported, first)
	}

	// Even a newly attested digest cannot overwrite a previous receipt for this artifact.
	changed := ciArgs("filesystem")
	original := readFixture(t, changed[reportArg])
	altered := original + "\n"
	before := fmt.Sprintf("%x", sha256.Sum256([]byte(original)))
	after := fmt.Sprintf("%x", sha256.Sum256([]byte(altered)))
	for _, index := range []int{manifestArg, expectedArg} {
		changed[index] = changedFixture(t, changed[index], before, after)
	}
	changed[reportArg] = "-"
	if code, out, stderr := execute(t, append(changed, "--db", db), altered); code != 1 || out != "" || !strings.Contains(stderr, "conflict") {
		t.Fatalf("changed digest under same ID: code=%d stdout=%q stderr=%q", code, out, stderr)
	}

	assertStoredCIResults(t, db, imported)
}

func assertStoredCIResults(t *testing.T, db string, imported []commandOutput) {
	t.Helper()
	s, err := store.NewWithPath(db)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := s.Close(); err != nil {
			t.Error(err)
		}
	}()
	ctx := t.Context()
	runs, err := s.QueryIngestRuns(ctx)
	if err != nil || len(runs) != 3 {
		t.Fatalf("want exactly three verified runs: %+v, %v", runs, err)
	}
	for i, name := range []string{"filesystem", "image", "empty"} {
		run := runs[i]
		body := readFixture(t, ciArgs(name)[reportArg])
		prefix := fmt.Sprintf("trivy-ci-v1:sha256:%x:", sha256.Sum256([]byte(body)))
		target := "fixture-fs"
		if name == "image" {
			target = "fixture-image"
		}
		observed := time.Date(2026, 12, 8, 18, i*10+1, 0, 0, time.UTC)
		if run.ID != imported[i].RunID || run.Scope != ciScope || run.Connector != "trivy" ||
			run.TrivyCI.Target != target || run.TrivyCI.ArtifactID != int64(73+i) ||
			!run.StartedAt.Equal(observed) || !strings.HasPrefix(run.Cursor, prefix) ||
			run.Result != model.IngestResultSuccess || run.Coverage != model.IngestCoveragePartial {
			t.Fatalf("%s: unexpected receipt %+v", name, run)
		}
	}
	assets, err := s.QueryAssets(ctx)
	if err != nil || len(assets) != 2 {
		t.Fatalf("want filesystem and image assets: %+v, %v", assets, err)
	}
	findings, err := s.QueryFindings(ctx)
	if err != nil || len(findings) != 2 {
		t.Fatalf("want both findings retained: %+v, %v", findings, err)
	}
	for i, kind := range []string{"filesystem", "container_image"} {
		nativeID := "synthetic/checkout"
		if i == 1 {
			nativeID = "sha256:" + strings.Repeat("a", 64)
		}
		var assetID string
		for _, asset := range assets {
			if asset.Type == kind && asset.NativeID == nativeID && asset.Account == ciScope && asset.Provider == "trivy" {
				assetID = asset.ID
			}
		}
		var findingID string
		for _, f := range findings {
			if f.AssetID == assetID && f.VulnerabilityID == "CVE-2099-0001" && f.SourceStatus == model.SourceStatusActive {
				findingID = f.ID
			}
		}
		obs, err := s.QueryObservations(ctx, findingID)
		if err != nil || assetID == "" || findingID == "" || len(obs) != 1 || obs[0].Source != "trivy" ||
			obs[0].Account != ciScope || obs[0].IngestRunID != runs[i].ID || !obs[0].ObservedAt.Equal(runs[i].StartedAt) {
			t.Fatalf("%s provenance lost: assets=%+v findings=%+v observations=%+v error=%v", kind, assets, findings, obs, err)
		}
	}
}

func TestTrivyCIRejectsInvalidEvidenceBeforeOpeningDatabase(t *testing.T) {
	for _, tc := range []struct {
		name             string
		index            int
		old, replacement string
	}{
		{"failed scan", expectedArg, `"scan_status": "success"`, `"scan_status": "failed"`},
		{"export denied", manifestArg, `"export_status": "success"`, `"export_status": "permission_denied"`},
		{"partial retrieval", expectedArg, `"retrieval_status": "success"`, `"retrieval_status": "partial"`},
		{"different run", manifestArg, `"run_id": 62`, `"run_id": 64`},
		{"different target", expectedArg, "fixture-fs", "fixture-other"},
		{"stale", expectedArg, `"1h"`, `"30s"`},
		{"invalid duration", expectedArg, `"1h"`, `"PRIVATE-TOKEN"`},
		{"different observation", expectedArg, "18:01:00Z", "18:00:30Z"},
		{"invalid UTC", expectedArg, "18:01:00Z", "18:01:00+00:00"},
		{"duplicate key", expectedArg, `"run_id": 62`, `"run_id": 1, "run_id": 62`},
		{"case alias", expectedArg, `"run_id"`, `"RUN_ID"`},
		{"unknown key", expectedArg, "{", `{"scope":"PRIVATE-TOKEN",`},
		{"invalid digest", expectedArg, `"report_sha256": "`, `"report_sha256": "bad`},
		{"oversized evidence", expectedArg, "{", "{" + strings.Repeat(" ", 8192)},
		{"oversized manifest", manifestArg, "{", "{" + strings.Repeat(" ", 8192)},
		{"changed bytes", reportArg, "{", "{ "},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args := ciArgs("filesystem")
			args[tc.index] = changedFixture(t, args[tc.index], tc.old, tc.replacement)
			db := filepath.Join(t.TempDir(), "never.db")
			for _, mode := range [][]string{{"--db", db}, {"--dry-run"}} {
				code, out, stderr := execute(t, append(args, mode...), "")
				if code != 1 || out != "" || stderr == "" || strings.Contains(stderr, "PRIVATE-TOKEN") {
					t.Fatalf("%v: code=%d stdout=%q stderr=%q", mode, code, out, stderr)
				}
				assertNoFile(t, db)
			}
		})
	}
}

func TestTrivyCIRequiresExplicitExclusiveOptions(t *testing.T) {
	for _, flags := range [][]string{
		{"--ci-manifest", "manifest.json"},
		{"--ci-expected", "expected.json"},
		{"--ci-manifest=", "--ci-expected=", "--observed-at", testObservedAt},
		{"--ci-manifest", "-", "--ci-expected", "expected.json"},
		{"--ci-manifest", "manifest.json", "--ci-expected", "https://example.invalid"},
		{"--ci-manifest", "manifest.json", "--ci-expected", "expected.json", "--observed-at", testObservedAt},
		{"--ci-manifest", "manifest.json", "--ci-expected", "expected.json", "--observed-at="},
		{"--ci-manifest", "manifest.json", "--ci-expected", "expected.json", "--run-id", "9efde342-e17b-4dcb-97c3-000000000000"},
		{"--ci-manifest", "manifest.json", "--ci-expected", "expected.json", "--run-id="},
	} {
		args := append([]string{"--input", "-", "--scope", ciScope, "--dry-run"}, flags...)
		code, out, stderr := execute(t, args, "")
		if code != 2 || out != "" || stderr == "" {
			t.Fatalf("%v: code=%d stdout=%q stderr=%q", args, code, out, stderr)
		}
	}
}
