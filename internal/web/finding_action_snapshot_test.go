package web

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/config"
	"github.com/g-kari/dependabot-alert-notice/internal/model"
)

func TestFindingActionSnapshotBrowser(t *testing.T) {
	runBoardSnapshot(t, "board-snapshot.mjs", 10)
}

func TestEmptyFindingActionSnapshotBrowser(t *testing.T) {
	runBoardSnapshot(t, "board-empty.mjs", 1)
}

func runBoardSnapshot(t *testing.T, script string, records int) {
	t.Helper()
	if os.Getenv("DEVSECOPS_BOARD_BFCACHE") != "1" {
		t.Skip("requires Chrome with BFCache and design-system Playwright")
	}
	srv, db := newFindingsAPITestServer(t)
	srv.cfgPath = filepath.Join(t.TempDir(), "config.yaml")
	srv.cfg.Targets = nil
	at := time.Now().UTC()
	boundary := browserQAConfigure(srv, at)
	srv.consoleNow = time.Now
	for i := 0; i < records; i++ {
		owner := fmt.Sprintf("team-%02d", i)
		srv.cfg.Targets = append(srv.cfg.Targets, config.Target{Owner: owner})
		_, err := db.SaveObservedWithError(t.Context(), &model.AlertRecord{Alert: model.Alert{Owner: owner, Repo: "service", Number: 1, State: "open", PackageName: "synthetic", FixedIn: "2", CVEID: "CVE-2099-0001", Severity: model.SeverityHigh, CreatedAt: at, UpdatedAt: at}})
		if err != nil {
			t.Fatal(err)
		}
	}
	h := srv.Handler()
	var gets atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		switch {
		case r.Method == "GET" && p == "/gets":
			if _, err := fmt.Fprint(w, gets.Load()); err != nil {
				t.Errorf("write board GET count: %v", err)
			}
			return
		case r.Method == "GET" && p == "/findings/actions":
			gets.Add(1)
		case r.Method == "GET" && (strings.HasPrefix(p, "/findings/") || p == "/findings" || p == "/settings"):
		case r.Method == "POST" && (p == "/settings/repositories/exclude" || p == "/settings/repositories/include"):
		default:
			http.NotFound(w, r)
			return
		}
		h.ServeHTTP(w, r)
	}))
	defer server.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "node", filepath.Join("../../design-system/test", script), server.URL)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("board snapshot: %v\n%s", err, out)
	}
	t.Logf("%s", out)
	boundary.mu.Lock()
	defer boundary.mu.Unlock()
	if len(boundary.calls) != 0 {
		t.Errorf("unexpected actions %v", boundary.calls)
	}
}
