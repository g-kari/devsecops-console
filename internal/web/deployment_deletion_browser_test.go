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

	"github.com/g-kari/dependabot-alert-notice/internal/store"
)

func TestDeploymentDeletionBrowser(t *testing.T) {
	if os.Getenv("DEVSECOPS_DEPLOYMENT_BROWSER") != "1" {
		t.Skip("requires design-system Playwright and Chromium")
	}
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
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Errorf("deployment deletion: %v\n%s", err, out)
			}
			if after := rows(); len(after) != 1 || after[0] != before[0] {
				t.Fatalf("expected only unchanged A %+v, got %+v", before[0], after)
			}
		})
	}
}
