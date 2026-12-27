package web

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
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
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	script := filepath.Join("..", "..", "scripts", "test_connectivity_stream_state.mjs")
	out, err := exec.CommandContext(ctx, node, "--test", script).CombinedOutput()
	if err != nil {
		t.Fatalf("connectivity stream state regression: %v\n%s", err, out)
	}
	t.Logf("%s", out)
}
