package web

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Exercise the production inline script with a deterministic EventSource fixture.
// The normal Go CI step runs this regression without modifying shared workflows.
func TestConnectivityStreamStateJavaScript(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		if os.Getenv("GITHUB_ACTIONS") == "true" {
			t.Fatalf("required Node runtime for connectivity regression: %v", err)
		}
		t.Skip("Node runtime unavailable for JavaScript regression")
	}
	start := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	script := filepath.Join("..", "..", "scripts", "test_connectivity_stream_state.mjs")
	out, err := exec.CommandContext(ctx, node, "--test", script).CombinedOutput()
	if err != nil {
		t.Fatalf("connectivity stream state regression: %v\n%s\n%s", err,
			connectivityStreamDiagnostics(time.Since(start), ctx.Err(), out), out)
	}
	t.Logf("%s", out)
}

func connectivityStreamDiagnostics(elapsed time.Duration, ctxErr error, out []byte) string {
	// Count only recognizable TAP or spec results. Output cannot establish child exit.
	count, last := 0, "unknown"
	for line := range strings.Lines(string(out)) {
		// Node's spec reporter repeats failed results below this heading.
		if strings.TrimRight(line, "\r\n") == "✖ failing tests:" {
			break
		}
		switch {
		case strings.HasPrefix(line, "ok "), strings.HasPrefix(line, "✔ "):
			last = "pass"
		case strings.HasPrefix(line, "not ok "), strings.HasPrefix(line, "✖ "):
			last = "fail"
		default:
			continue
		}
		count++
	}
	return fmt.Sprintf("elapsed=%s deadline_exceeded=%t observed_results=%d last_result=%s",
		elapsed, ctxErr == context.DeadlineExceeded, count, last)
}

func TestConnectivityStreamDiagnostics(t *testing.T) {
	for _, tc := range []struct {
		name, output string
		ctxErr       error
		want         string
	}{
		{"no result", "unrecognized detail", context.DeadlineExceeded, "deadline_exceeded=true observed_results=0 last_result=unknown"},
		{"mid run", "ok 1 - synthetic\r\n# Subtest: next\r\n", context.DeadlineExceeded, "deadline_exceeded=true observed_results=1 last_result=pass"},
		{"after results", strings.Repeat("✔ synthetic (1ms)\n", 7) + "ℹ tests 7\n", context.DeadlineExceeded, "deadline_exceeded=true observed_results=7 last_result=pass"},
		{"ordinary failure", "ok 1 - synthetic\nnot ok 2 - synthetic\n  detail\n", nil, "deadline_exceeded=false observed_results=2 last_result=fail"},
		{"spec mid run", "✖ first (1ms)\n", context.DeadlineExceeded, "deadline_exceeded=true observed_results=1 last_result=fail"},
		{"spec failure recap", "✖ first (1ms)\n✔ second (2ms)\nℹ tests 2\n\n✖ failing tests:\n\ntest at spec.mjs:1:31\n✖ first (1ms)\n",
			nil, "deadline_exceeded=false observed_results=2 last_result=pass"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			want := "elapsed=250ms " + tc.want
			if got := connectivityStreamDiagnostics(250*time.Millisecond, tc.ctxErr, []byte(tc.output)); got != want {
				t.Errorf("diagnostics = %q, want %q", got, want)
			}
		})
	}
}
