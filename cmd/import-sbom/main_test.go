package main

import (
	"bytes"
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
