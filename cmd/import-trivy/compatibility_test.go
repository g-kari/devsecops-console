package main

import (
	"crypto/sha256"
	"fmt"
	"path/filepath"
	"testing"
)

const (
	compatLocalError = "input validation failed: invalid or unsupported Trivy JSON"
	compatCIError    = "CI verification or Trivy report validation failed"
	compatRepoHint   = "; Trivy repository reports are unsupported; an explicitly scoped filesystem or container_image report is required"
	compatCDXHint    = "; CycloneDX inventory is not a Trivy vulnerability report; consult the separate import-sbom contract"
	compatSPDXHint   = "; SPDX inventory is not supported by this importer"
)

func TestTrivyUnsupportedReportDiagnostics(t *testing.T) {
	for _, tc := range []struct {
		name, report, hint string
	}{
		{"repository", `{"SchemaVersion":2,"ArtifactType":"repository","ArtifactName":"PRIVATE-TOKEN","Results":[]}`, compatRepoHint},
		{"cyclonedx artifact", `{"SchemaVersion":2,"ArtifactType":"cyclonedx","Results":[]}`, compatCDXHint},
		{"spdx artifact", `{"SchemaVersion":2,"ArtifactType":"spdx","Results":[]}`, compatSPDXHint},
		{"cyclonedx document", `{"bomFormat":"CycloneDX","specVersion":"1.6","components":[]}`, compatCDXHint},
		{"spdx document", `{"spdxVersion":"SPDX-2.3","packages":[]}`, compatSPDXHint},
		{"unknown artifact", `{"SchemaVersion":2,"ArtifactType":"PRIVATE-TOKEN","Results":[]}`, ""},
		{"unknown schema", `{"SchemaVersion":3,"ArtifactType":"repository","Results":[]}`, ""},
		{"duplicate artifact", `{"SchemaVersion":2,"ArtifactType":"repository","ArtifactType":"spdx","Results":[]}`, ""},
		{"case alias", `{"SchemaVersion":2,"ArtifactType":"repository","artifacttype":"spdx","Results":[]}`, ""},
		{"conflicting markers", `{"bomFormat":"CycloneDX","spdxVersion":"SPDX-2.3"}`, ""},
		{"conflicting envelopes", `{"SchemaVersion":2,"ArtifactType":"repository","bomFormat":"CycloneDX","Results":[]}`, ""},
		{"malformed", `{"SchemaVersion":2,"ArtifactType":"repository"`, ""},
		{"trailing", `{"SchemaVersion":2,"ArtifactType":"repository","Results":[]} {}`, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := filepath.Join(t.TempDir(), "never.db")
			for _, mode := range [][]string{{"--db", db}, {"--dry-run"}} {
				code, out, stderr := execute(t, append(requiredArgs(), mode...), tc.report)
				if code != 1 || out != "" || stderr != compatLocalError+tc.hint+"\n" {
					t.Fatalf("mode %v: code=%d stdout=%q stderr=%q; want rejection %q", mode, code, out, stderr, compatLocalError+tc.hint)
				}
				assertNoFile(t, db)
			}
		})
	}
}

func TestCIUnsupportedReportDiagnosticsRequireVerifiedReceipt(t *testing.T) {
	args := ciArgs("filesystem")
	oldReport := readFixture(t, args[reportArg])
	report := `{"SchemaVersion":2,"ArtifactType":"repository","ArtifactName":"PRIVATE-TOKEN","Results":[]}`
	oldDigest := fmt.Sprintf("%x", sha256.Sum256([]byte(oldReport)))
	newDigest := fmt.Sprintf("%x", sha256.Sum256([]byte(report)))
	args[reportArg] = changedFixture(t, args[reportArg], oldReport, report)
	args = withBothCIFields(t, args, oldDigest, newDigest)
	db := filepath.Join(t.TempDir(), "never.db")
	for _, mode := range [][]string{{"--db", db}, {"--dry-run"}} {
		for _, tc := range []struct {
			name string
			args []string
			hint string
		}{
			{"matched receipt", args, compatRepoHint},
			{"mismatched report hash", replaceCompatibilityArg(args, reportArg, changedFixture(t, args[reportArg], "PRIVATE-TOKEN", "CHANGED")), ""},
			{"failed manifest export", replaceCompatibilityArg(args, manifestArg, changedFixture(t, args[manifestArg], `"export_status": "success"`, `"export_status": "failed"`)), ""},
			{"stale expectation", replaceCompatibilityArg(args, expectedArg, changedFixture(t, args[expectedArg], `"1h"`, `"30s"`)), ""},
		} {
			t.Run(tc.name, func(t *testing.T) {
				code, out, stderr := execute(t, append(tc.args, mode...), "")
				if code != 1 || out != "" || stderr != compatCIError+tc.hint+"\n" {
					t.Fatalf("mode %v: code=%d stdout=%q stderr=%q; want rejection %q", mode, code, out, stderr, compatCIError+tc.hint)
				}
				assertNoFile(t, db)
			})
		}
	}
}

func replaceCompatibilityArg(args []string, i int, value string) []string {
	result := append([]string(nil), args...)
	result[i] = value
	return result
}

func TestTrivyCompatibilityLeavesExplicitEmptyReportValid(t *testing.T) {
	report := `{"SchemaVersion":2,"ArtifactType":"filesystem","ArtifactName":"example:local","Results":[]}`
	db := filepath.Join(t.TempDir(), "never.db")
	code, out, stderr := execute(t, append(requiredArgs(), "--db", db, "--dry-run"), report)
	if code != 0 || stderr != "" {
		t.Fatalf("valid empty report: code=%d stderr=%q", code, stderr)
	}
	got := decodeOutput(t, out)
	if !got.DryRun || got.Findings != 0 || got.Observations != 0 {
		t.Fatalf("unexpected summary: %+v", got)
	}
	assertNoFile(t, db)
}
