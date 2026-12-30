package web

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/config"
	"github.com/g-kari/dependabot-alert-notice/internal/model"
	"github.com/g-kari/dependabot-alert-notice/internal/store"
)

func TestDeploymentDeletionBrowser(t *testing.T) {
	if os.Getenv("DEVSECOPS_DEPLOYMENT_BROWSER") != "1" {
		t.Skip("requires design-system Playwright, Chromium and Firefox")
	}
	// CI checks the parent PASS. Run also returns true for skipped subtests.
	deletionCompleted := make(map[string]bool)
	repoCompleted := make(map[string]bool)
	rssCompleted := make(map[string]bool)
	for _, width := range []string{"320", "1440"} {
		t.Run(width, func(t *testing.T) {
			srv, db := newFindingsAPITestServer(t)
			id := seedConsoleDependabot(t, db, "portal", 707, "CVE-2099-0707")
			prefix := strings.Repeat("x", 63)
			a, b := prefix+"A", prefix+"B"
			for _, env := range []string{a, b} {
				if err := db.SaveFindingContext(t.Context(), store.FindingContext{
					FindingID: id, Environment: env, DeployedVersion: "version-" + strings.TrimPrefix(env, prefix), Exposure: "internal",
				}); err != nil {
					t.Fatal(err)
				}
			}
			rows := func() []store.FindingContext {
				t.Helper()
				contexts, err := db.FindingContexts(t.Context(), []string{id})
				if err != nil {
					t.Fatal(err)
				}
				return contexts[id]
			}
			before := rows()
			if len(before) != 2 || before[0].Environment != a || before[1].Environment != b {
				t.Fatalf("unexpected fixture: %+v", before)
			}
			mux := http.NewServeMux()
			handler := srv.Handler()
			mux.Handle("GET /findings/"+id, handler)
			mux.Handle("/settings/finding-context/"+id, handler)
			server := httptest.NewServer(mux)
			defer server.Close()

			ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
			defer cancel()
			cmd := exec.CommandContext(ctx, "node", "../../design-system/test/deployment-deletion.mjs", server.URL, id, width, b)
			out, err := cmd.CombinedOutput()
			if err != nil || strings.TrimSpace(string(out)) != "Deployment deletion passed "+width {
				t.Fatalf("deployment deletion incomplete: %v\n%s", err, out)
			}
			if after := rows(); len(after) != 1 || after[0] != before[0] {
				t.Fatalf("expected only unchanged A %+v, got %+v", before[0], after)
			}
			deletionCompleted[width] = true
		})
		t.Run("Repositories/"+width, func(t *testing.T) {
			checkRepositoryReturn(t, width, repoCompleted)
		})
		t.Run("RSS/"+width, func(t *testing.T) {
			checkRSSReturn(t, width, rssCompleted)
		})
	}
	checkRepositoryIdentity(t)
	for _, required := range []string{"320", "1440"} {
		if !deletionCompleted[required] {
			t.Errorf("deployment deletion did not complete at width %s", required)
		}
		if !repoCompleted[required] {
			t.Errorf("repository return did not complete at width %s", required)
		}
		if !rssCompleted[required] {
			t.Errorf("RSS return did not complete at width %s", required)
		}
	}
}

func newSettingsBrowserServer(t *testing.T) (*Server, *store.Store, *browserQABoundary) {
	for _, key := range []string{"SLACK_BOT_TOKEN", "SLACK_APP_TOKEN", "DISCORD_WEBHOOK_URL"} {
		t.Setenv(key, "")
	}
	srv, db := newFindingsAPITestServer(t)
	boundary := browserQAConfigure(srv, time.Now())
	srv.consoleNow = time.Now // Each persisted revision needs a distinct timestamp.
	srv.cfgPath = filepath.Join(t.TempDir(), "config.yaml")
	return srv, db, boundary
}

func checkRSSReturn(t *testing.T, width string, completed map[string]bool) {
	srv, _, boundary := newSettingsBrowserServer(t)
	srv.cfg.RSS = config.RSSConfig{
		Enabled: true, RefreshInterval: time.Hour, RequestTimeout: 10 * time.Second, MaxItemsPerFeed: 100, RetentionDays: 90,
	}
	for _, suffix := range []string{"a", "old", "c"} {
		srv.cfg.RSS.Feeds = append(srv.cfg.RSS.Feeds, config.RSSFeed{
			Name: "Shared", URL: "https://example.invalid/" + suffix, Enabled: true,
		})
	}
	mux := http.NewServeMux()
	handler := srv.Handler()
	mux.Handle("GET /settings", handler)
	mux.Handle("POST /settings/rss/{index}/edit", handler)
	mux.Handle("POST /settings/rss/{index}/toggle", handler)
	mux.Handle("POST /settings/rss/{index}/delete", handler)
	server := httptest.NewServer(mux)
	defer server.Close()

	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "node", "../../design-system/test/rss-return.mjs", server.URL, width)
	out, err := cmd.CombinedOutput()
	if err != nil || strings.TrimSpace(string(out)) != "RSS return passed "+width {
		t.Fatalf("RSS return incomplete: %v\n%s", err, out)
	}
	saved, err := config.Load(srv.cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if saved.ConfigRevision != 6 || saved.RSS.Enabled || len(saved.RSS.Feeds) != 0 {
		t.Fatal("expected six changes ending with empty, disabled RSS")
	}
	boundary.mu.Lock()
	defer boundary.mu.Unlock()
	if len(boundary.calls) != 0 {
		t.Fatalf("unexpected external operations: %v", boundary.calls)
	}
	completed[width] = true
}

func checkRepositoryReturn(t *testing.T, width string, completed map[string]bool) {
	srv, db, boundary := newSettingsBrowserServer(t)
	srv.cfg.Targets = nil
	// Keep enough rows below bravo to place its button at the viewport top on desktop.
	owners := []string{"alpha", "bravo", "charlie", "delta", "echo", "foxtrot", "golf", "hotel", "india", "juliet", "kilo", "lima"}
	for _, owner := range owners {
		srv.cfg.Targets = append(srv.cfg.Targets, config.Target{Owner: owner})
		if _, err := db.SaveObservedWithError(t.Context(), &model.AlertRecord{Alert: model.Alert{Owner: owner, Repo: "shared", Number: 1, State: "open"}}); err != nil {
			t.Fatal(err)
		}
	}
	mux := http.NewServeMux()
	handler := srv.Handler()
	mux.Handle("GET /settings", handler)
	mux.Handle("POST /settings/repositories/exclude", handler)
	mux.Handle("POST /settings/repositories/include", handler)
	server := httptest.NewServer(mux)
	defer server.Close()

	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "node", "../../design-system/test/repository-return.mjs", server.URL, width)
	out, err := cmd.CombinedOutput()
	if err != nil || strings.TrimSpace(string(out)) != "Repository return passed "+width {
		t.Fatalf("repository return incomplete: %v\n%s", err, out)
	}
	saved, err := config.Load(srv.cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if saved.ConfigRevision != 2 || len(saved.Targets) != len(owners) {
		t.Fatal("expected two changes and all original targets")
	}
	for i, owner := range owners {
		if target := saved.Targets[i]; target.Owner != owner || target.Repo != "" || len(target.Excludes) != 0 {
			t.Fatalf("expected restored organization target for %s", owner)
		}
	}
	boundary.mu.Lock()
	defer boundary.mu.Unlock()
	if len(boundary.calls) != 0 {
		t.Fatalf("unexpected external operations: %v", boundary.calls)
	}
	completed[width] = true
}

func checkRepositoryIdentity(t *testing.T) {
	t.Helper()
	srv, db, boundary := newSettingsBrowserServer(t)
	srv.cfg.Targets = nil
	repo := strings.Repeat("w", 100)
	for _, suffix := range []string{"a", "b", "c", "d"} {
		owner := strings.Repeat("m", 38) + suffix
		target := config.Target{Owner: owner}
		if suffix == "c" {
			target.Excludes = []string{repo}
		}
		srv.cfg.Targets = append(srv.cfg.Targets, target)
		if _, err := db.SaveObservedWithError(t.Context(), &model.AlertRecord{Alert: model.Alert{Owner: owner, Repo: repo, Number: 1, State: "open"}}); err != nil {
			t.Fatal(err)
		}
	}
	mux := http.NewServeMux()
	mux.Handle("GET /settings", srv.Handler())
	server := httptest.NewServer(mux)
	defer server.Close()
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	out, err := exec.CommandContext(ctx, "node", "../../design-system/test/repository-identity.mjs", server.URL).CombinedOutput()
	if err != nil || strings.TrimSpace(string(out)) != "Repository identity passed" {
		t.Fatalf("repository identity incomplete: %v\n%s", err, out)
	}
	boundary.mu.Lock()
	defer boundary.mu.Unlock()
	if len(boundary.calls) != 0 {
		t.Fatal(boundary.calls)
	}
}
