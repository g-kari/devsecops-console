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

func TestDeploymentIdentityBrowser(t *testing.T) {
	if os.Getenv("DEVSECOPS_DEPLOYMENT_BROWSER") != "1" {
		t.Skip("requires design-system Playwright, Chromium and Firefox")
	}
	srv, db := newFindingsAPITestServer(t)
	id := seedConsoleDependabot(t, db, "portal", 707, "CVE-2099-0707")
	prefix := strings.Repeat("x", 63)
	a, b := prefix+"A", prefix+"B"
	for _, env := range []string{a, b, prefix + "C"} {
		if err := db.SaveFindingContext(t.Context(), store.FindingContext{
			FindingID: id, Environment: env, DeployedVersion: "initial", Exposure: "internal",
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
	if len(before) != 3 || before[0].Environment != a || before[1].Environment != b {
		t.Fatalf("unexpected fixture: %+v", before)
	}
	mux := http.NewServeMux()
	handler := srv.Handler()
	mux.Handle("GET /findings/"+id, handler)
	mux.Handle("/settings/finding-context/"+id, handler)
	server := httptest.NewServer(mux)
	defer server.Close()

	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "node", "../../design-system/test/deployment-identity.mjs", server.URL, id, b)
	out, err := cmd.CombinedOutput()
	if err != nil || !strings.HasSuffix(strings.TrimSpace(string(out)), "Deployment identity passed") {
		t.Fatalf("deployment identity incomplete: %v\n%s", err, out)
	}
	t.Log(string(out))
	if after := rows(); len(after) != 3 || after[0] != before[0] || after[2] != before[2] || after[1].Environment != b || after[1].DeployedVersion != "latest-32" {
		t.Fatalf("expected only B updated, got %+v", after)
	}
}
