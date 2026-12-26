package web

import (
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/adapter"
	"github.com/g-kari/dependabot-alert-notice/internal/store"
)

func TestRecordedIntegrationsWithSavedSBOM(t *testing.T) {
	srv, db := newFindingsAPITestServer(t)
	ctx := t.Context()
	at := time.Date(2026, 12, 1, 3, 0, 0, 0, time.UTC)
	srv.consoleNow = func() time.Time { return at }
	req := adapter.SBOMRequest{
		Target:     adapter.SBOMTarget{Asset: "payments", Build: "007", Artifact: "sha256:" + strings.Repeat("a", 64)},
		Kind:       "sbom",
		Status:     "complete",
		ObservedAt: at.Add(-2 * time.Hour),
	}
	document, err := os.ReadFile("../adapter/testdata/sbom.json")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.ImportSBOM(ctx, req, document); err != nil {
		t.Fatal(err)
	}
	feed := req
	feed.Kind, feed.ObservedAt = "feed", at.Add(-time.Hour)
	feedBody := []byte(`{"source":"fixture-db","timestamp":"2026-12-01T00:00:00Z","version":1,"entries":[{"purl":"pkg:npm/example@1.0.0","cve":"CVE-2026-1234"}]}`)
	if _, err := db.ImportSBOM(ctx, feed, feedBody); err != nil {
		t.Fatal(err)
	}
	feedOnly := feed
	feedOnly.Target = adapter.SBOMTarget{Asset: "feed-only", Build: "008", Artifact: "sha256:" + strings.Repeat("b", 64)}
	if _, err := db.ImportSBOM(ctx, feedOnly, feedBody); err != nil {
		t.Fatal(err)
	}
	assetID, err := req.Target.Scope()
	if err != nil {
		t.Fatal(err)
	}
	feedOnlyID, err := feedOnly.Target.Scope()
	if err != nil {
		t.Fatal(err)
	}
	ordinary, err := db.StartIngestRun(ctx, "dependabot", "example/synthetic", at.Add(-time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if err := db.FinishIngestRun(ctx, ordinary.ID, "success", "partial", "", at); err != nil {
		t.Fatal(err)
	}
	before := nativeSnapshot(t, db)
	query := "?as_of=" + at.Format(time.RFC3339Nano)

	t.Run("generic integration APIs", func(t *testing.T) {
		for _, version := range []string{"v1", "v2"} {
			t.Run(version, func(t *testing.T) {
				w := findingsAPIRequest(t, srv, http.MethodGet, "/api/"+version+"/connectors/status"+query, http.StatusOK)
				var page store.ConnectorStatusPage
				if err := json.Unmarshal(w.Body.Bytes(), &page); err != nil {
					t.Fatal(err)
				}
				if page.Total != 1 || len(page.Items) != 1 || page.Items[0].Source != "dependabot" || page.Items[0].LatestAttempt.ID != ordinary.ID {
					t.Errorf("SBOM receipt obscured unrelated connector: %+v", page)
				}
			})
		}
	})
	t.Run("recorded integrations", func(t *testing.T) {
		body := nativeConsoleRequest(t, srv, http.MethodGet, "/integrations"+query, http.StatusOK)
		for _, want := range []string{ordinary.ID, `href="/assets?provider=cyclonedx"`, "フィードのみ", "--history"} {
			if !strings.Contains(body, want) {
				t.Errorf("recorded integrations missing %q", want)
			}
		}
		if strings.Contains(body, feedOnlyID) {
			t.Error("feed-only scope projected as a general connector")
		}
		nativeConsoleRequest(t, srv, http.MethodHead, "/integrations"+query, http.StatusOK)
	})
	t.Run("overview", func(t *testing.T) {
		body := nativeConsoleRequest(t, srv, http.MethodGet, "/security", http.StatusOK)
		if strings.Contains(body, "収集記録を読み込めません") || !strings.Contains(body, ordinary.ID) || !strings.Contains(body, `href="/assets?provider=cyclonedx"`) {
			t.Error("overview collection history unavailable or separate SBOM evidence link missing")
		}
	})
	t.Run("separate distribution evidence", func(t *testing.T) {
		body := nativeConsoleRequest(t, srv, http.MethodGet, "/assets?provider=cyclonedx", http.StatusOK)
		if !strings.Contains(body, assetID) || strings.Contains(body, feedOnlyID) {
			t.Error("asset destination did not separate saved distribution from feed-only history")
		}
	})
	if after := nativeSnapshot(t, db); after != before {
		t.Fatal("recorded integration or asset reads changed persisted records")
	}
}
