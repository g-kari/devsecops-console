package web

import (
	"context"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/store"
)

// Run with DEVSECOPS_ASSET_BROWSER=1 after installing design-system dependencies.
// CHROME_PATH optionally selects a local Chromium executable.
func TestAssetDetailInitialBrowser(t *testing.T) {
	if os.Getenv("DEVSECOPS_ASSET_BROWSER") != "1" {
		t.Skip("asset browser test not requested")
	}
	srv, db := newFindingsAPITestServer(t)
	boundary := browserQAConfigure(srv, time.Now())
	const advisory = "CVE-2099-0001"
	normal := seedConsoleDependabot(t, db, "aaa", 1, advisory)
	if err := db.SaveFindingContext(t.Context(), store.FindingContext{FindingID: normal, Environment: "production"}); err != nil {
		t.Fatal(err)
	}
	long := seedConsoleDependabot(t, db, strings.Repeat("longname", 11), 2, advisory)
	server, audit := browserQAServer(t, srv, false)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "node", "../../design-system/test/asset-detail.mjs", server.URL, normal, long)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Errorf("asset detail: %v\n%s", err, out)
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
