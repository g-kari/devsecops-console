package web

import (
	"context"
	"os"
	"os/exec"
	"testing"
	"time"
)

// Run with DEVSECOPS_OVERVIEW_BROWSER=1 after installing design-system dependencies.
func TestOverviewBrowser(t *testing.T) {
	if os.Getenv("DEVSECOPS_OVERVIEW_BROWSER") != "1" {
		t.Skip("overview browser test not requested")
	}
	at := time.Date(2026, 11, 9, 12, 0, 0, 0, time.UTC)
	args := []string{"../../design-system/test/overview.mjs"}
	for _, name := range []string{"normal", "empty", "partial"} {
		srv, db := newFindingsAPITestServer(t)
		boundary := browserQAConfigure(srv, at)
		id := ""
		if name != "empty" {
			id = seedConsoleDependabot(t, db, "service", 1, "CVE-2099-0001")
		}
		if name == "partial" {
			if _, err := db.StartIngestRun(t.Context(), "synthetic_unknown_source", "synthetic", at); err != nil {
				t.Fatal(err)
			}
		}
		server, audit := browserQAServer(t, srv, false)
		args = append(args, name, server.URL, id)
		t.Cleanup(func() {
			audit.mu.Lock()
			defer audit.mu.Unlock()
			boundary.mu.Lock()
			defer boundary.mu.Unlock()
			if len(audit.Violations) != 0 || len(boundary.calls) != 0 {
				t.Errorf("%s: unexpected requests %v or actions %v", name, audit.Violations, boundary.calls)
			}
		})
	}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	out, err := exec.CommandContext(ctx, "node", args...).CombinedOutput()
	t.Logf("%s", out)
	if err != nil {
		t.Fatalf("overview browser: %v", err)
	}
}
