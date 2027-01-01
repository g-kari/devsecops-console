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

// Pin the entire rendered element independently of the template, including attributes.
const ledgerHistoryScript = `<script id="asset-history" data-cfasync="false">
  if (location.hash === '#asset-first' && performance.getEntriesByType('navigation')[0]?.type === 'back_forward') {
    document.getElementsByName('asset-first')[0]?.removeAttribute('name');
  }
</script>`

const emptyBoardCount = `<span id="empty-page-count">このページの更新候補 0件</span>`

func nativeScriptsAllowed(method, target string, status int, body string) bool {
	path, _, _ := strings.Cut(target, "?")
	var expected string
	switch {
	case target == "/security" && strings.Contains(body, `<article class="console-severe-item">`):
		expected = overviewHistoryScript
	case path == "/assets" && strings.Contains(body, `<a name="asset-first" id="asset-link-`):
		expected = ledgerHistoryScript
	case path == "/findings/actions" && strings.Contains(body, `<article class="finding-target" id="action-`):
		expected = boardHistoryScript
	case path == "/findings/actions" && strings.Contains(body, emptyBoardCount):
		expected = emptyBoardHistoryScript
	}
	if method == http.MethodGet && status == http.StatusOK && expected != "" {
		before, after, found := strings.Cut(strings.ReplaceAll(body, "\r\n", "\n"), expected)
		if !found {
			return false
		}
		body = before + after
	}
	return !strings.Contains(strings.ToLower(body), "<script")
}

func TestNativeScriptsOnlyAllowExactHistoryHelpers(t *testing.T) {
	const article = `<article class="finding-target" id="action-example"></article>`
	const board = article + boardHistoryScript
	const emptyBoard = emptyBoardCount + emptyBoardHistoryScript
	const first = `<a name="asset-first" id="asset-link-example"></a>`
	const ledger = first + ledgerHistoryScript
	for _, tc := range []struct {
		name, path, body string
		allowed          bool
	}{
		{"ledger", "/assets?offset=20", ledger, true},
		{"board", "/findings/actions?limit=10", board, true},
		{"missing board helper", "/findings/actions", article, false},
		{"empty board with helper", "/findings/actions", boardHistoryScript, false},
		{"empty results", "/findings/actions?cve=CVE-2099-0001", emptyBoard, true},
		{"missing empty helper", "/findings/actions", emptyBoardCount, false},
		{"empty helper alone", "/findings/actions", emptyBoardHistoryScript, false},
		{"empty helper elsewhere", "/findings", emptyBoard, false},
		{"empty helper on populated board", "/findings/actions", article + emptyBoardHistoryScript, false},
		{"empty helper duplicate", "/findings/actions", emptyBoard + emptyBoardHistoryScript, false},
		{"empty helper extra", "/findings/actions", emptyBoard + "<ScRiPt>extra()</ScRiPt>", false},
		{"changed empty helper", "/findings/actions", strings.Replace(emptyBoard, "persisted", "unexpected", 1), false},
		{"board elsewhere", "/findings/example", board, false},
		{"board duplicate", "/findings/actions", board + boardHistoryScript, false},
		{"board extra", "/findings/actions", board + "<ScRiPt>extra()</ScRiPt>", false},
		{"changed board", "/findings/actions", strings.Replace(board, "preventScroll", "unexpected", 1), false},
		{"wrong helper", "/findings/actions", article + ledgerHistoryScript, false},
		{"empty", "/assets", "", true},
		{"missing", "/assets", first, false},
		{"empty with script", "/assets", ledgerHistoryScript, false},
		{"detail", "/assets/example", ledger, false},
		{"other page", "/findings", ledger, false},
		{"duplicate", "/assets", ledger + ledgerHistoryScript, false},
		{"extra", "/assets", ledger + "<ScRiPt>extra()</ScRiPt>", false},
		{"changed body", "/assets", strings.Replace(ledger, "removeAttribute", "unexpected", 1), false},
		{"external", "/assets", strings.Replace(ledger, "<script", `<script src="/extra.js"`, 1), false},
	} {
		if got := nativeScriptsAllowed(http.MethodGet, tc.path, http.StatusOK, tc.body); got != tc.allowed {
			t.Errorf("%s: allowed=%t, want %t", tc.name, got, tc.allowed)
		}
	}
}

// Run with DEVSECOPS_LEDGER_BROWSER=1 after installing design-system dependencies and Playwright browsers.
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
	ctx, cancel := context.WithTimeout(t.Context(), 9*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "node", "../../design-system/test/ledger-history.mjs", server.URL)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("ledger history: %v\n%s", err, out)
	}
	t.Logf("%s", out)
}
