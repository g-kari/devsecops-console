package main

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/g-kari/dependabot-alert-notice/internal/store"
)

func TestOfflineSBOMValidatesBeforeOpenAndReadsOnlyRequestedDistribution(t *testing.T) {
	path := filepath.Join(t.TempDir(), "synthetic.sqlite")
	target := []string{"--asset", "payments", "--build", "007", "--artifact", "sha256:" + strings.Repeat("a", 64)}
	input := []string{"--kind", "sbom", "--status", "complete", "--observed-at", "2026-12-01T01:00:00Z"}
	data, err := os.ReadFile("../../internal/adapter/testdata/sbom.json")
	if err != nil {
		t.Fatal(err)
	}
	run := func(wantOK bool, raw []byte, args ...string) []byte {
		t.Helper()
		var out bytes.Buffer
		err := execute(append(target, args...), bytes.NewReader(raw), &out)
		if (err == nil) != wantOK || (!wantOK && (out.Len() != 0 || strings.Contains(err.Error(), "private-value"))) {
			t.Fatalf("args %v output=%s err=%v", args, out.String(), err)
		}
		return out.Bytes()
	}
	withDB := append([]string{"--db", path}, input...)
	run(false, bytes.ReplaceAll(data, []byte("payments"), []byte("private-value")), withDB...)
	run(false, data, append(input, "--db", "file://private-value")...)
	run(false, data, "--db", path, "--history")
	run(true, data, append(input, "--dry-run")...)
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("validation opened DB: %v", err)
	}
	for _, replay := range []bool{false, true} {
		var got store.SBOMResult
		if err := json.Unmarshal(run(true, data, withDB...), &got); err != nil || got.Replay != replay || got.Observations != 1 {
			t.Fatalf("replay %v got %+v err=%v", replay, got, err)
		}
	}
	var history []store.SBOMRecord
	if err := json.Unmarshal(run(true, nil, "--db", path, "--history"), &history); err != nil || len(history) != 1 || history[0].Update.Version != 1 {
		t.Fatalf("history %+v err=%v", history, err)
	}
	target[3] = "008"
	var state store.SBOMCurrent
	if err := json.Unmarshal(run(true, nil, "--db", path, "--current"), &state); err != nil || state.Components != nil || state.InventoryStatus != "unknown" {
		t.Fatalf("wrong distribution %+v err=%v", state, err)
	}
}

func TestOfflineSBOMReportsBusyAndInvalidDatabaseSeparately(t *testing.T) {
	path := filepath.Join(t.TempDir(), "private-value.sqlite")
	args := []string{"--asset", "payments", "--build", "007", "--artifact", "sha256:" + strings.Repeat("a", 64), "--kind", "sbom", "--status", "missing", "--observed-at", "2026-12-01T01:00:00Z", "--db", path}
	checkFailure := func(code string) {
		t.Helper()
		var out bytes.Buffer
		err := execute(args, bytes.NewReader(nil), &out)
		if err == nil || !strings.Contains(err.Error(), code) || strings.Contains(err.Error(), "private-value") || out.Len() != 0 {
			t.Fatalf("want sanitized %s failure without receipt, got %v %s", code, err, out.String())
		}
	}
	bad := bytes.Repeat([]byte("private-value"), 32)
	if err := os.WriteFile(path, bad, 0600); err != nil {
		t.Fatal(err)
	}
	checkFailure("SQLITE_NOTADB")
	if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, bad) {
		t.Fatalf("invalid file modified: %v", err)
	}
	path = filepath.Join(t.TempDir(), "locked.sqlite")
	args[len(args)-1] = path
	db, err := sql.Open("sqlite", path+"?_txlock=immediate")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Errorf("close lock holder: %v", err)
		}
	})
	tx, err := db.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	checkFailure("SQLITE_BUSY")
}

func TestOfflineSBOMThreeWriters(t *testing.T) {
	path := filepath.Join(t.TempDir(), "synthetic.sqlite")
	args := []string{"--asset", "payments", "--build", "007", "--artifact", "sha256:" + strings.Repeat("a", 64), "--db", path}
	raw, err := os.ReadFile("../../internal/adapter/testdata/sbom.json")
	if err != nil {
		t.Fatal(err)
	}
	for round := range 2 {
		// Each invocation opens its own connection, just like separate processes.
		input := append(args, "--kind", "sbom", "--status", "complete", "--observed-at", "2026-12-01T01:00:00Z")
		type response struct {
			out store.SBOMResult
			err error
		}
		results := make(chan response, 3)
		start := make(chan struct{})
		for range 3 {
			go func() {
				<-start
				var b bytes.Buffer
				var got store.SBOMResult
				err := execute(input, bytes.NewReader(raw), &b)
				if err == nil {
					err = json.Unmarshal(b.Bytes(), &got)
				}
				results <- response{got, err}
			}()
		}
		close(start)
		writes := 0
		for range 3 {
			r := <-results
			if r.err != nil {
				t.Errorf("round %d failed: %v", round, r.err)
				continue
			}
			if !r.out.Replay {
				writes++
			}
		}
		if writes != 1-round {
			t.Errorf("round %d new writes = %d, want %d", round, writes, 1-round)
		}
	}
	var out bytes.Buffer
	if err := execute(append(args, "--history"), nil, &out); err != nil {
		t.Fatal(err)
	}
	var history []store.SBOMRecord
	if err := json.Unmarshal(out.Bytes(), &history); err != nil || len(history) != 1 || history[0].Observations != 1 {
		t.Fatalf("parallel history %+v err=%v", history, err)
	}
}
