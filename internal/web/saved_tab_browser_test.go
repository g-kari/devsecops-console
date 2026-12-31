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

	checkTemporaryDelete(t, server.URL)

	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	// Require every Firefox scenario even if the script exits successfully early.
	const expectedFirefox = `PASS Firefox 320
PASS Firefox 320 suffix
PASS Firefox 320 retry
PASS Firefox 320 manual
PASS Firefox 1440
PASS Firefox 1440 suffix
PASS Firefox 1440 retry
PASS Firefox 1440 manual`
	out, err := exec.CommandContext(ctx, "node", "../../design-system/test/saved-picker.mjs", server.URL).CombinedOutput()
	t.Logf("%s", out)
	if err != nil || strings.TrimSpace(string(out)) != expectedFirefox {
		t.Fatalf("Firefox saved picker did not complete all scenarios at both widths (exit error: %v)", err)
	}

	out, err = exec.CommandContext(ctx, "node", "../../scripts/browser_saved_tab.mjs", server.URL, t.TempDir()).CombinedOutput()
	t.Logf("%s", out)
	if err != nil {
		t.Fatalf("saved tab browser: %v", err)
	}
	remaining := savedTabChromeCases()
	for line := range strings.Lines(string(out)) {
		key := strings.TrimSpace(line)
		if !remaining[key] {
			t.Fatalf("unexpected or duplicate Chrome result: %q", key)
		}
		delete(remaining, key)
	}
	for missing := range remaining {
		t.Fatalf("%d Chrome cases incomplete, including %q", len(remaining), missing)
	}
	for _, theme := range []string{"light", "dark"} {
		checkSavedDelete(t, ctx, theme)
	}
}

// Keep the expected matrix independent of the browser script's iteration.
func savedTabChromeCases() map[string]bool {
	cases := make(map[string]bool)
	flags := []bool{false, true}
	for _, personal := range flags {
		for _, pending := range flags {
			for _, manual := range flags {
				cases[fmt.Sprintf("PASS Chrome personal=%t pending=%t manual=%t switch", personal, pending, manual)] = true
			}
		}
		for _, width := range []int{320, 1440} {
			for _, theme := range []string{"light", "dark"} {
				add := func(manual string, click, failure bool, wait int) {
					cases[fmt.Sprintf("PASS Chrome personal=%t pending=false manual=%s width=%d theme=%s click=%t failure=%t wait=%d",
						personal, manual, width, theme, click, failure, wait)] = true
				}
				for _, click := range flags {
					add("false", click, false, 0)
					for _, manual := range []string{"false", "true", "wheel"} {
						add(manual, click, true, 100)
					}
				}
				add("false", false, true, 0)
			}
		}
	}
	return cases
}

func checkSavedDelete(t *testing.T, ctx context.Context, theme string) {
	t.Helper()
	s, _ := newFindingsAPITestServer(t)
	actor, protected := privateFixture(t, s, searchDB(t), "synthetic-delete")
	privatePost(t, protected, actor, privateForm("初動確認", "severity=high"), http.StatusOK)
	privatePost(t, protected, actor, privateForm("担当確認", "severity=low"), http.StatusOK)

	// Only expose this synthetic session to same-origin fixture requests.
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.RawQuery == "" {
			switch r.URL.Path {
			case "/findings/saved", "/findings/saved.js", privateList:
				if r.Method == http.MethodGet {
					protected.ServeHTTP(w, actor.request(r.Method, r.URL.Path, nil))
					return
				}
			case privateWrite:
				if r.Method == http.MethodPost && r.Header.Get("Origin") == "http://"+r.Host && r.ParseForm() == nil && r.PostForm.Get("action") == "delete" {
					protected.ServeHTTP(w, actor.request(r.Method, privateWrite, r.PostForm))
					return
				}
			}
		}
		http.NotFound(w, r)
	}))
	defer server.Close()

	out, err := exec.CommandContext(ctx, "node", "../../design-system/test/saved-delete.mjs", server.URL, theme).CombinedOutput()
	t.Logf("%s", out)
	if err != nil || strings.TrimSpace(string(out)) != "PASS Chrome delete "+theme {
		t.Fatalf("saved delete browser scenarios incomplete (exit error: %v)", err)
	}
}

func checkTemporaryDelete(t *testing.T, origin string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	out, err := exec.CommandContext(ctx, "node", "../../design-system/test/temporary-delete.mjs", origin).CombinedOutput()
	t.Logf("%s", out)
	if err != nil || strings.TrimSpace(string(out)) != "PASS temporary delete 32" {
		t.Fatalf("temporary delete browser scenarios incomplete (exit error: %v)", err)
	}
}
