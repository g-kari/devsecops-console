package web

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/model"
	"github.com/g-kari/dependabot-alert-notice/internal/store"
)

// Run with DEVSECOPS_ASSET_BROWSER=1 after installing design-system dependencies.
// CHROME_PATH optionally selects a local Chromium executable.
func TestAssetLedgerBrowser(t *testing.T) {
	if os.Getenv("DEVSECOPS_ASSET_BROWSER") != "1" {
		t.Skip("asset browser test not requested")
	}
	srv, db := newFindingsAPITestServer(t)
	boundary := browserQAConfigure(srv, time.Now())
	for n := 1; n <= 2; n++ {
		seedConsoleDependabot(t, db, "aaa", n, "CVE-2099-0001")
	}
	server, audit := browserQAServer(t, srv, false)
	// Exercise long, identical names with different types using the real renderer.
	name := "合成資産-" + strings.Repeat("example", 10)
	items := []store.ConsoleAssetItem{
		{Asset: model.Asset{ID: "asset-a", NativeID: name, Type: "function"}, Findings: 2},
		{Asset: model.Asset{ID: "asset-b", NativeID: name, Type: "role"}, Findings: 2},
	}
	data := nativeAssetsPage{Title: "Assets", Query: store.ConsoleAssetQuery{Limit: 50}, Page: store.ConsoleAssetPage{Items: items, Total: len(items), Limit: 50}}
	w := httptest.NewRecorder()
	srv.renderNativeFindings(w, httptest.NewRequest(http.MethodGet, "/assets", nil), http.StatusOK, "assets.html", data)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "node", "../../design-system/test/asset-ledger.mjs", server.URL)
	cmd.Stdin = w.Body
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Errorf("asset ledger: %v\n%s", err, out)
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
