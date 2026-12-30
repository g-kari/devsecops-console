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
)

func TestSavedTabBrowser(t *testing.T) {
	if os.Getenv("DEVSECOPS_SAVED_TAB_BROWSER") != "1" {
		t.Skip("saved tab browser test not requested")
	}
	s, db := newFindingsAPITestServer(t)
	seedAPIFinding(t, db, "browser", 1, model.SeverityLow, "open")
	page := decodeFindingPage(t, findingsAPIRequest(t, s, http.MethodGet, "/api/v1/findings", http.StatusOK))
	if len(page.Items) != 1 {
		t.Fatalf("expected one synthetic finding, got %d", len(page.Items))
	}
	detail := "/findings/" + page.Items[0].ID
	actor, protected := privateFixture(t, s, searchDB(t), "synthetic-tab")
	privatePost(t, protected, actor, privateForm("初動確認", "severity=low"), http.StatusOK)

	// Keep the synthetic session server-side. Only the search header crosses
	// from the browser into the protected handler.
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/findings/saved", "/findings/saved.js", privateList, privateList + "/results", "/findings/saved/results", detail:
			if r.Method == http.MethodGet && r.URL.RawQuery == "" {
				req := actor.request(http.MethodGet, r.URL.Path, nil)
				req.Header.Set(savedSearchHeader, r.Header.Get(savedSearchHeader))
				protected.ServeHTTP(w, req)
				return
			}
		}
		http.NotFound(w, r)
	}))
	defer server.Close()

	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	// Require both Firefox cases even if the script exits successfully without running them.
	out, err := exec.CommandContext(ctx, "node", "../../design-system/test/saved-picker.mjs", server.URL).CombinedOutput()
	t.Logf("%s", out)
	if err != nil || strings.TrimSpace(string(out)) != "PASS Firefox 320\nPASS Firefox 1440" {
		t.Fatalf("Firefox saved picker did not complete both widths (exit error: %v)", err)
	}

	out, err = exec.CommandContext(ctx, "node", "../../scripts/browser_saved_tab.mjs", server.URL, t.TempDir()).CombinedOutput()
	t.Logf("%s", out)
	if err != nil {
		t.Fatalf("saved tab browser: %v", err)
	}
}
