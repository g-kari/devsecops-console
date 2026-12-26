package store

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestConnectorStatusKeepsDistributionSBOMSeparate(t *testing.T) {
	s := newConnectorStatusStore(t)
	ctx := t.Context()
	req := sbomRequest("sbom", 1)
	applySBOM(t, s, req, sbomDocument(t, 1, "1.0.0", true))
	applySBOM(t, s, sbomRequest("feed", 2), sbomFeed(1, "1.0.0"))
	scope, err := req.Target.Scope()
	if err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 12, 1, 3, 0, 0, 0, time.UTC)
	ordinary := insertConnectorStatusRun(t, s, 1, "dependabot", "example/synthetic", "success", "partial", at, &at)
	feed := insertConnectorStatusRun(t, s, 2, "epss_feed", "cves-sha256:fixture", "success", "partial", at, &at)
	before := journalSnapshot(t, s, false)

	for _, tc := range []struct {
		name string
		read func(context.Context, ConnectorStatusQuery) (ConnectorStatusPage, error)
		want int
	}{
		{"v1", s.QueryConnectorStatusPage, 1},
		{"v2", s.QueryConnectorStatusPageV2, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			page, err := tc.read(ctx, ConnectorStatusQuery{AsOf: at, Limit: 50})
			if err != nil {
				t.Errorf("SBOM receipt broke independent connector history: %v", err)
			} else {
				if page.Total != tc.want || len(page.Items) != tc.want {
					t.Errorf("total=%d items=%d; want %d distinct generic receipt groups", page.Total, len(page.Items), tc.want)
				}
				seen := map[string]bool{}
				for _, item := range page.Items {
					seen[item.Source] = true
					if item.Source == "dependabot" && item.LatestAttempt.ID != ordinary {
						t.Error("independent receipt lost")
					}
					if item.Source == "epss_feed" && item.LatestAttempt.ID != feed {
						t.Error("v2 feed receipt lost")
					}
					if item.Source == "cyclonedx" || item.Source == "sbom_feed" {
						t.Error("distribution-only receipt entered the frozen connector contract")
					}
				}
				if !seen["dependabot"] || seen["epss_feed"] != (tc.want == 2) {
					t.Errorf("ordinary and v2 feed source contract changed: %+v", seen)
				}
				if page.Boundary.ConfiguredScopes != nil || page.Boundary.UnscannedScopes != nil || page.Boundary.AssetDenominator != nil {
					t.Error("independent receipt count established unsupported coverage")
				}
			}
			exact, err := tc.read(ctx, ConnectorStatusQuery{AsOf: at, Limit: 50, Source: "dependabot", Scope: "example/synthetic"})
			if err != nil || exact.Total != 1 || len(exact.Items) != 1 || exact.Items[0].LatestAttempt.ID != ordinary {
				t.Errorf("exact ordinary receipt was lost: %+v %v", exact, err)
			}
			excluded, err := tc.read(ctx, ConnectorStatusQuery{AsOf: at, Limit: 50, Scope: scope})
			if err != nil || excluded.Total != 0 || len(excluded.Items) != 0 {
				t.Errorf("distribution scope projected as generic receipt: %+v %v", excluded, err)
			}
			for _, source := range []string{"cyclonedx", "sbom_feed"} {
				if _, err := tc.read(ctx, ConnectorStatusQuery{AsOf: at, Limit: 50, Source: source}); err == nil {
					t.Errorf("frozen %s source contract now accepts %s", tc.name, source)
				}
			}
		})
	}
	history, err := s.QuerySBOMHistory(ctx, req.Target, 10, 0)
	if err != nil || len(history) != 2 {
		t.Fatalf("separate SBOM receipts unavailable: %+v %v", history, err)
	}
	if after := journalSnapshot(t, s, false); after != before {
		t.Fatal("receipt or SBOM read changed persisted records")
	}

	insertConnectorStatusRun(t, s, 3, "unknown_synthetic_connector", "unknown", "success", "partial", at, &at)
	for _, read := range []func(context.Context, ConnectorStatusQuery) (ConnectorStatusPage, error){s.QueryConnectorStatusPage, s.QueryConnectorStatusPageV2} {
		if _, err := read(ctx, ConnectorStatusQuery{AsOf: at, Limit: 50}); !errors.Is(err, ErrInvalidConnectorSnapshot) {
			t.Errorf("genuinely unknown retained origin was silently excluded: %v", err)
		}
	}
}
