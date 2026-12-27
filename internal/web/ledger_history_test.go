package web

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// Run with DEVSECOPS_LEDGER_BROWSER=1 after installing design-system dependencies and Playwright WebKit.
func TestAssetLedgerHistoryBrowser(t *testing.T) {
	if os.Getenv("DEVSECOPS_LEDGER_BROWSER") != "1" {
		t.Skip("requires design-system Playwright and installed browsers")
	}
	srv, db := newFindingsAPITestServer(t)
	for i := 1; i <= 53; i++ {
		seedConsoleDependabot(t, db, fmt.Sprintf("service%02d", i), i, fmt.Sprintf("CVE-2099-%04d", i))
	}
	h := srv.Handler()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || (r.URL.Path != "/assets" && !strings.HasPrefix(r.URL.Path, "/assets/")) {
			http.NotFound(w, r)
			return
		}
		h.ServeHTTP(w, r)
	}))
	defer server.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "node", "../../design-system/test/ledger-history.mjs", server.URL)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("ledger history: %v\n%s", err, out)
	}
	t.Logf("%s", out)
}
