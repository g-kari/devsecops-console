package main

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"io"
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
	checkFailure := func(codes ...string) {
		t.Helper()
		var out bytes.Buffer
		err := execute(args, bytes.NewReader(nil), &out)
		if err == nil || strings.Contains(err.Error(), "private-value") || out.Len() != 0 {
			t.Fatalf("want sanitized failure without receipt, got %v %s", err, out.String())
		}
		for _, code := range codes {
			if !strings.Contains(err.Error(), code) {
				t.Errorf("missing diagnostic %q in %v", code, err)
			}
		}
	}
	bad := bytes.Repeat([]byte("private-value"), 32)
	if err := os.WriteFile(path, bad, 0600); err != nil {
		t.Fatal(err)
	}
	checkFailure("SQLITE_NOTADB", "base schema migration")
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
	checkFailure("SQLITE_BUSY", "base schema migration")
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

type offlineSBOMProbeReader struct {
	reads int
}

func (r *offlineSBOMProbeReader) Read(_ []byte) (int, error) {
	r.reads++
	return 0, io.EOF
}

func TestOfflineSBOMRejectsContradictoryFlagsBeforeInputOrDB(t *testing.T) {
	const pathPlaceholder = "fixture-db-path"
	target := []string{"--asset", "payments", "--build", "007", "--artifact", "sha256:" + strings.Repeat("a", 64)}
	input := []string{"--kind", "sbom", "--status", "missing", "--observed-at", "2026-12-01T01:00:00Z"}
	for _, tc := range []struct {
		name string
		args []string
		want string
	}{
		{"current-empty-kind", []string{"--db", pathPlaceholder, "--current", "--kind="}, "select exactly one operation"},
		{"history-empty-status", []string{"--db", pathPlaceholder, "--history", "--status="}, "select exactly one operation"},
		{"current-empty-clock", []string{"--db", pathPlaceholder, "--current", "--observed-at="}, "select exactly one operation"},
		{"dry-run-empty-db", append(append([]string{}, input...), "--dry-run", "--db="), "select exactly one operation"},
		{"dry-run-zero-offset", append(append([]string{}, input...), "--dry-run", "--offset=0"), "select exactly one operation"},
		{"import-zero-offset", append(append([]string{}, input...), "--db", pathPlaceholder, "--offset=0"), "select exactly one operation"},
		{"current-zero-offset", []string{"--db", pathPlaceholder, "--current", "--offset=0"}, "select exactly one operation"},
		{"missing-db", input, "--db requires"},
		{"empty-db", append(append([]string{}, input...), "--db="), "--db requires"},
		{"blank-db", append(append([]string{}, input...), "--db", " "), "--db requires"},
		{"history-missing-db", []string{"--history"}, "--db requires"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "synthetic.sqlite")
			args := append([]string{}, tc.args...)
			for i := range args {
				if args[i] == pathPlaceholder {
					args[i] = path
				}
			}
			r := &offlineSBOMProbeReader{}
			var out bytes.Buffer
			err := execute(append(append([]string{}, target...), args...), r, &out)
			if err == nil || !strings.Contains(err.Error(), tc.want) || r.reads != 0 || out.Len() != 0 {
				t.Errorf("want %q before stdin/DB; got err=%v reads=%d output=%d", tc.want, err, r.reads, out.Len())
			}
			if _, err := os.Stat(path); !os.IsNotExist(err) {
				t.Fatalf("unexpected DB path after invalid operation: %v", err)
			}
		})
	}
}

func TestOfflineSBOMExplicitHistoryOffsetAndDryRunStillWork(t *testing.T) {
	path := filepath.Join(t.TempDir(), "synthetic.sqlite")
	target := []string{"--asset", "payments", "--build", "007", "--artifact", "sha256:" + strings.Repeat("a", 64)}
	input := []string{"--kind", "sbom", "--status", "missing", "--observed-at", "2026-12-01T01:00:00Z"}
	join := func(args ...string) []string { return append(append([]string{}, target...), args...) }
	var out bytes.Buffer
	r := &offlineSBOMProbeReader{}
	if err := execute(join(append(append([]string{}, input...), "--dry-run", "--current=false")...), r, &out); err != nil || r.reads == 0 {
		t.Fatalf("dry run err=%v reads=%d", err, r.reads)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("dry run opened DB: %v", err)
	}
	out.Reset()
	if err := execute(join(append(append([]string{}, input...), "--db", path)...), bytes.NewReader(nil), &out); err != nil {
		t.Fatal(err)
	}
	for _, flags := range [][]string{{"--current"}, {"--history", "--offset=0", "--dry-run=false"}} {
		r := &offlineSBOMProbeReader{}
		out.Reset()
		if err := execute(join(append([]string{"--db", path}, flags...)...), r, &out); err != nil || r.reads != 0 || out.Len() == 0 {
			t.Fatalf("read mode %v err=%v reads=%d output=%d", flags, err, r.reads, out.Len())
		}
	}
}

func TestOfflineSBOMReportsSecurityMigrationWithoutPrivateData(t *testing.T) {
	path := filepath.Join(t.TempDir(), "private-value.sqlite")
	db, err := store.NewWithPath(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	raw, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec("DELETE FROM app_migrations WHERE version=2"); err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec(`INSERT INTO alert_records(owner,repo,number,alert_json,state,notified_at)
	  VALUES('synthetic','repo',1,'{"number":"private-value"}','open','2026-12-01T00:00:00Z')`); err != nil {
		t.Fatal(err)
	}
	if err := raw.Close(); err != nil {
		t.Fatal(err)
	}
	args := []string{"--asset", "payments", "--build", "007", "--artifact", "sha256:" + strings.Repeat("a", 64), "--kind", "sbom", "--status", "missing", "--observed-at", "2026-12-01T01:00:00Z", "--db", path}
	var out bytes.Buffer
	err = execute(args, bytes.NewReader(nil), &out)
	if err == nil || !strings.Contains(err.Error(), "security schema migration") || strings.Contains(err.Error(), "private-value") || out.Len() != 0 {
		t.Fatalf("want sanitized migration stage and no receipt; got %v, length %d", err, out.Len())
	}
	raw, err = sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := raw.Close(); err != nil {
			t.Errorf("close verification database: %v", err)
		}
	}()
	var count int
	if err := raw.QueryRow("SELECT COUNT(*) FROM alert_records WHERE number=1").Scan(&count); err != nil || count != 1 {
		t.Fatalf("legacy record not preserved: %d %v", count, err)
	}
	var migration int
	if err := raw.QueryRow("SELECT COUNT(*) FROM app_migrations WHERE version=2").Scan(&migration); err != nil || migration != 0 {
		t.Fatalf("failed migration advanced marker: %d %v", migration, err)
	}
}

func TestOfflineSBOMWriterUsesBoundedBusyTimeout(t *testing.T) {
	path := filepath.Join(t.TempDir(), "synthetic.sqlite")
	db, err := sql.Open("sqlite", localWriterDSN(path))
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := db.Close(); err != nil {
			t.Errorf("close writer database: %v", err)
		}
	}()
	var millis int
	if err := db.QueryRow("PRAGMA busy_timeout").Scan(&millis); err != nil || millis != 2000 {
		t.Fatalf("expected driver busy_timeout of 2000ms, got %d: %v", millis, err)
	}
	tx, err := db.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := tx.Rollback(); err != nil {
			t.Errorf("roll back writer transaction: %v", err)
		}
	}()
	other, err := sql.Open("sqlite", path+"?_busy_timeout=0&_txlock=immediate")
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := other.Close(); err != nil {
			t.Errorf("close competing database: %v", err)
		}
	}()
	if otherTx, err := other.BeginTx(t.Context(), nil); err == nil {
		_ = otherTx.Rollback()
		t.Fatal("writer transaction did not reserve the database before reading")
	} else if !strings.Contains(databaseError("fixture", err).Error(), "SQLITE_BUSY") {
		t.Fatalf("expected writer lock, got %v", err)
	}
}
