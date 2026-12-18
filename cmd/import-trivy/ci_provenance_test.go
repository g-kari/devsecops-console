package main

import (
	"database/sql"
	"path/filepath"
	"strings"
	"testing"
)

// These values were recorded before CI provenance was added (2866261).
const (
	fixtureRunID  = "4147c9dd-01ad-8bdf-bc00-fc84d161ee93"
	legacyReceipt = "trivy-v1:sha256:aea355920bbad953e15a6fd2dfbd8b318f324e3ddb9c4be89d5bc5f37c2a3cab:c3c07bc708f582ee4f2824569434b820102d6107a570a047187d9a8c9b08f0ca"
)

func withBothCIFields(t *testing.T, args []string, old, replacement string) []string {
	t.Helper()
	for _, index := range []int{manifestArg, expectedArg} {
		args[index] = changedFixture(t, args[index], old, replacement)
	}
	return args
}

func successfulImport(t *testing.T, args []string) commandOutput {
	t.Helper()
	code, out, stderr := execute(t, args, "")
	if code != 0 || stderr != "" {
		t.Fatalf("import %v: code=%d stdout=%q stderr=%q", args, code, out, stderr)
	}
	return decodeOutput(t, out)
}

func requireImportConflict(t *testing.T, args []string) {
	t.Helper()
	if code, out, stderr := execute(t, args, ""); code != 1 || out != "" || stderr != "cannot import CI report: run ID conflict with stored receipt\n" {
		t.Fatalf("want conflict: code=%d stdout=%q stderr=%q", code, out, stderr)
	}
}

func TestTrivyCIRejectsChangedProvenanceEvenWhenBothRecordsAgree(t *testing.T) {
	path := filepath.Join(t.TempDir(), "fixture.db")
	args := append(ciArgs("filesystem"), "--db", path)
	first := successfulImport(t, args)
	if first.Replay || first.RunID != fixtureRunID {
		t.Fatalf("first import changed the established UUID: %+v", first)
	}
	for _, tc := range []struct{ name, old, replacement string }{
		{"target", "fixture-fs", "fixture-other"},
		{"commit", strings.Repeat("ab", 20), strings.Repeat("cd", 20)},
		{"scanner version", "v0.68.1", "v0.69.0"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			changed := withBothCIFields(t, ciArgs("filesystem"), tc.old, tc.replacement)
			if dry := successfulImport(t, append(changed, "--dry-run")); dry.RunID != first.RunID {
				t.Fatalf("changed provenance escaped replay checks via a new ID: %+v", dry)
			}
			requireImportConflict(t, append(changed, "--db", path))
			if replay := successfulImport(t, args); !replay.Replay || replay.RunID != first.RunID {
				t.Fatalf("original receipt lost after conflict: %+v", replay)
			}
		})
	}
}

func TestTrivyCITracksDifferentTargetsOfIdenticalFilesystemReports(t *testing.T) {
	path := filepath.Join(t.TempDir(), "fixture.db")
	first := successfulImport(t, append(ciArgs("filesystem"), "--db", path))
	secondArgs := withBothCIFields(t, ciArgs("filesystem"), "fixture-fs", "fixture-other")
	secondArgs = withBothCIFields(t, secondArgs, `"artifact_id": 73`, `"artifact_id": 76`)
	second := successfulImport(t, append(secondArgs, "--db", path))
	if first.RunID == second.RunID || second.Replay {
		t.Fatalf("two artifacts collapsed: first=%+v second=%+v", first, second)
	}

	db := openFixtureDB(t, path)
	rows, err := db.QueryContext(t.Context(), `
		SELECT o.finding_id, r.id, json_extract(r.body_json,'$.trivy_ci.artifact_id'),
			json_extract(r.body_json,'$.trivy_ci.target'), json_extract(r.body_json,'$.trivy_ci.commit'),
			json_extract(r.body_json,'$.trivy_ci.scanner_version')
		FROM observations o JOIN ingest_runs r ON r.id=o.ingest_run_id ORDER BY r.rowid`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := rows.Close(); err != nil {
			t.Error(err)
		}
	}()
	var originalID string
	for _, want := range []struct {
		run      string
		artifact int
		target   string
	}{
		{first.RunID, 73, "fixture-fs"}, {second.RunID, 76, "fixture-other"},
	} {
		var finding, run, target, commit, scanner string
		var artifact int
		if !rows.Next() {
			t.Fatalf("missing observation for %s: %v", want.target, rows.Err())
		}
		if err := rows.Scan(&finding, &run, &artifact, &target, &commit, &scanner); err != nil {
			t.Fatal(err)
		}
		if originalID == "" {
			originalID = finding
		}
		if finding != originalID || run != want.run || artifact != want.artifact || target != want.target ||
			commit != strings.Repeat("ab", 20) || scanner != "v0.68.1" {
			t.Fatalf("wrong provenance for %+v: %s %s %d %s %s %s", want, finding, run, artifact, target, commit, scanner)
		}
	}
	if rows.Next() || rows.Err() != nil {
		t.Fatalf("expected exactly two observations: %v", rows.Err())
	}
}

func openFixtureDB(t *testing.T, path string) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Error(err)
		}
	})
	return db
}

func TestTrivyCILegacyReceiptStaysReadableWithoutUnverifiedBackfill(t *testing.T) {
	path := filepath.Join(t.TempDir(), "legacy.db")
	ci := ciArgs("filesystem")
	local := []string{"--input", ci[reportArg], "--scope", ciScope, "--observed-at", "2026-12-08T18:01:00Z", "--run-id", fixtureRunID, "--db", path}
	// The pre-change CI receipt was byte-identical to this explicit local import.
	if first := successfulImport(t, local); first.Replay {
		t.Fatal("first local import treated as replay")
	}
	db := openFixtureDB(t, path)
	check := func() {
		t.Helper()
		var cursor, body string
		if err := db.QueryRowContext(t.Context(), "SELECT cursor,body_json FROM ingest_runs WHERE id=?", fixtureRunID).Scan(&cursor, &body); err != nil {
			t.Fatal(err)
		}
		if cursor != legacyReceipt || strings.Contains(body, "trivy_ci") {
			t.Fatalf("legacy receipt changed: %s", body)
		}
	}
	check()
	requireImportConflict(t, append(ci, "--db", path))
	if replay := successfulImport(t, local); !replay.Replay {
		t.Fatalf("exact legacy replay failed: %+v", replay)
	}
	check()
}
