package web

import (
	"context"
	"os"
	"os/exec"
	"testing"
	"time"
)

// Run with DEVSECOPS_ASSET_BROWSER=1 after installing design-system dependencies.
// CHROME_PATH optionally selects a local Chromium executable.
func TestAssetPaginationBrowser(t *testing.T) {
	runAssetPaginationBrowser(t, "history")
}

// TestAssetPaginationSpacingBrowser isolates the 20-row layout assertion from
// history restoration so CI can require the spacing regression independently.
func TestAssetPaginationSpacingBrowser(t *testing.T) {
	runAssetPaginationBrowser(t, "spacing")
}

func runAssetPaginationBrowser(t *testing.T, mode string) {
	t.Helper()
	if os.Getenv("DEVSECOPS_ASSET_BROWSER") != "1" {
		t.Skip("asset browser test not requested")
	}
	srv, db := newFindingsAPITestServer(t)
	boundary := browserQAConfigure(srv, time.Now())
	var second, third string
	for _, repo := range []string{"aaa", "bbb", "ccc"} {
		for n := 1; n <= 45; n++ {
			id := seedConsoleDependabot(t, db, repo, n, "CVE-2099-0001")
			if repo == "ccc" && n == 25 {
				second = id
			}
			if repo == "ccc" && n == 5 {
				third = id
			}
		}
	}
	server, audit := browserQAServer(t, srv, false)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "node", "../../design-system/test/asset-history.mjs", server.URL, second, third, mode)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Errorf("asset history: %v\n%s", err, out)
	} else {
		t.Logf("%s", out)
	}
	audit.mu.Lock()
	defer audit.mu.Unlock()
	boundary.mu.Lock()
	defer boundary.mu.Unlock()
	if len(audit.Violations) != 0 || len(boundary.calls) != 0 {
		t.Errorf("unexpected requests %v or actions %v", audit.Violations, boundary.calls)
	}
}
