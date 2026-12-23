package store

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/config"
)

func TestMonitoringCurrentProjectionMatchesSummary(t *testing.T) {
	ctx := context.Background()
	s := newSecurityQueryTestStore(t)
	at := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	const actor = "10000000-0000-4000-8000-000000000001"
	a := ConnectorTarget{Kind: "repository", Subject: actor, Scope: "example/a"}
	b := ConnectorTarget{Kind: "repository", Subject: actor, Scope: "example/b"}
	if err := s.SaveConnectorInventory(ctx, ConnectorInventory{Source: "dependabot", Revision: 1, ValidFrom: at, ValidUntil: at.Add(time.Hour), State: "complete", Targets: []ConnectorTarget{a, b}}); err != nil {
		t.Fatal(err)
	}
	q := ConnectorStatusQuery{Source: "dependabot", AsOf: at.Add(time.Minute), Limit: 1}
	for _, tc := range []struct {
		name           string
		targets        []config.Target
		total          int
		state, summary string
	}{
		{"removed", []config.Target{{Owner: "example", Repo: "b"}}, 1, "complete", "対象1"},
		{"exclusion", []config.Target{{Owner: "example", Excludes: []string{"a"}}}, 2, "open", "不明（個別指定1件）"},
		{"new explicit", []config.Target{{Owner: "example", Repo: "b"}, {Owner: "example", Repo: "c"}}, 2, "open", "不明（個別指定"},
		{"configured empty", []config.Target{}, 0, "known_empty", "設定対象なし"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			snap := config.Snapshot{Revision: 2, Config: config.Config{Targets: tc.targets}}
			p, err := s.MonitoringCoverage(ctx, q, &snap, at.Add(2*time.Hour))
			if err != nil || p.Total != tc.total || p.InventoryState != tc.state || !strings.Contains(p.MonitoringSummary(tc.targets), tc.summary) {
				t.Fatalf("total %d state %s summary %s err %v", p.Total, p.InventoryState, p.MonitoringSummary(tc.targets), err)
			}
			if tc.name == "new explicit" {
				q2 := q
				q2.Limit = 20
				all, err := s.MonitoringCoverage(ctx, q2, &snap, at.Add(2*time.Hour))
				if err != nil {
					t.Fatal(err)
				}
				found := false
				for _, item := range all.Items {
					if item.Scope == "example/c" {
						found = true
						if item.Status != "unknown" || item.LastSuccess != nil || item.ResultCount != nil {
							t.Fatal("new target must have no attributed evidence")
						}
					}
				}
				if !found {
					t.Fatal("new target absent")
				}
			}
			raw, err := s.RecordedMonitoringCoverage(ctx, q)
			if err != nil || raw.Total != 2 || !strings.Contains(raw.MonitoringSummary(tc.targets), "対象2") {
				t.Fatalf("recorded data changed: %d %v", raw.Total, err)
			}
		})
	}
	expired := q
	expired.AsOf = at.Add(3 * time.Hour)
	snap := config.Snapshot{Revision: 2, Config: config.Config{Targets: []config.Target{{Owner: "example", Repo: "c"}}}}
	invalid, err := s.MonitoringCoverage(ctx, expired, &snap, expired.AsOf)
	if err != nil || invalid.InventoryState != "unknown" || invalid.Total != 0 || !strings.Contains(invalid.MonitoringSummary(snap.Config.Targets), "台帳の期限切れ") {
		t.Fatalf("expired view must remain unknown: %+v %v", invalid, err)
	}

}

func TestK422CurrentPolicyBoundary(t *testing.T) {
	ctx := context.Background()
	at := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	q := ConnectorStatusQuery{Source: "dependabot", AsOf: at.Add(time.Minute), Limit: 20}
	actor := "10000000-0000-4000-8000-000000000001"
	a := ConnectorTarget{Kind: "repository", Scope: "example/a", Subject: actor}
	owner := ConnectorTarget{Kind: "owner", Scope: "example", Subject: actor}
	for _, tc := range []struct {
		name, oldState, wantState string
		oldTargets                []ConnectorTarget
		snapshot                  *config.Snapshot
		wantTotal                 int
		wantUnknownOwner          string
	}{
		{"expand repo to owner", "complete", "open", []ConnectorTarget{a}, &config.Snapshot{Revision: 2, Config: config.Config{Targets: []config.Target{{Owner: "example"}}}}, 2, "example"},
		{"new owner", "complete", "open", []ConnectorTarget{a}, &config.Snapshot{Revision: 2, Config: config.Config{Targets: []config.Target{{Owner: "example", Repo: "a"}, {Owner: "new"}}}}, 2, "new"},
		{"removed exclusion on owner", "open", "open", []ConnectorTarget{a, owner}, &config.Snapshot{Revision: 2, Config: config.Config{Targets: []config.Target{{Owner: "example"}}}}, 2, ""},
		{"old known empty", "known_empty", "open", nil, &config.Snapshot{Revision: 2, Config: config.Config{Targets: []config.Target{{Owner: "example"}}}}, 1, "example"},
		{"old not configured", "not_configured", "open", nil, &config.Snapshot{Revision: 2, Config: config.Config{Targets: []config.Target{{Owner: "example", Repo: "a"}}}}, 1, ""},
		{"actual config nil targets", "complete", "not_configured", []ConnectorTarget{a}, &config.Snapshot{Revision: 2}, 0, ""},
		{"explicit empty targets", "complete", "known_empty", []ConnectorTarget{a}, &config.Snapshot{Revision: 2, Config: config.Config{Targets: []config.Target{}}}, 0, ""},
		{"no snapshot", "complete", "complete", []ConnectorTarget{a}, nil, 1, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := newSecurityQueryTestStore(t)
			if err := db.SaveConnectorInventory(ctx, ConnectorInventory{Source: "dependabot", Revision: 1, ValidFrom: at, ValidUntil: at.Add(time.Hour), State: tc.oldState, Targets: tc.oldTargets}); err != nil {
				t.Fatal(err)
			}
			p, err := db.MonitoringCoverage(ctx, q, tc.snapshot, at.Add(2*time.Hour))
			if err != nil || p.Total != tc.wantTotal || p.InventoryState != tc.wantState {
				t.Fatalf("unexpected page %+v error %v", p, err)
			}
			if tc.snapshot != nil && (p.CurrentPolicyRevision == nil || *p.CurrentPolicyRevision != 2) {
				t.Fatal("missing current policy revision")
			}
			if tc.snapshot == nil && p.CurrentPolicyRevision != nil {
				t.Fatal("missing snapshot attributed a current policy")
			}
			if tc.wantState == "open" {
				for _, g := range p.Groups {
					if g.TargetDenominator != nil || g.CoverageRate != nil {
						t.Fatal("old denominator retained")
					}
				}
			}
			if tc.wantUnknownOwner != "" {
				found := false
				for _, i := range p.Items {
					if i.Kind == "owner" && i.Scope == tc.wantUnknownOwner {
						found = true
						if i.Subject != "unknown" || i.Status != "unknown" || i.ResultCount != nil || i.LatestAttempt != nil || i.LastSuccess != nil {
							t.Fatal("invented owner receipt")
						}
					}
				}
				if !found {
					t.Fatal("missing newly selected owner")
				}
			}
			raw, err := db.QueryConnectorCoverage(ctx, q)
			if err != nil || raw.Total != len(tc.oldTargets) || raw.InventoryState != tc.oldState {
				t.Fatalf("historic data mutated: %+v %v", raw, err)
			}
		})
	}
}

func TestK422SameRevisionOwnerEnumeration(t *testing.T) {
	ctx := context.Background()
	at := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	q := ConnectorStatusQuery{Source: "dependabot", AsOf: at.Add(time.Minute), Limit: 20}
	actor := "10000000-0000-4000-8000-000000000001"
	a := ConnectorTarget{Kind: "repository", Scope: "example/a", Subject: actor}
	other := ConnectorTarget{Kind: "repository", Scope: "other/b", Subject: actor}
	for _, tc := range []struct {
		name, state, want string
		revision          uint64
		targets           []ConnectorTarget
		policy            []config.Target
		wantTotal         int
		wantRate          bool
	}{
		{"same complete", "complete", "complete", 1, []ConnectorTarget{a}, []config.Target{{Owner: "example"}}, 1, true},
		{"same known empty", "known_empty", "known_empty", 1, nil, []config.Target{{Owner: "example"}}, 0, false},
		{"old complete", "complete", "open", 2, []ConnectorTarget{a}, []config.Target{{Owner: "example"}}, 2, false},
		{"old known empty", "known_empty", "open", 2, nil, []config.Target{{Owner: "example"}}, 1, false},
		{"same incomplete", "open", "open", 1, []ConnectorTarget{a}, []config.Target{{Owner: "example"}}, 2, false},
		{"same mismatched policy", "complete", "open", 1, []ConnectorTarget{a, other}, []config.Target{{Owner: "example"}}, 2, false},
		{"same absent explicit target", "complete", "open", 1, []ConnectorTarget{a}, []config.Target{{Owner: "example"}, {Owner: "new", Repo: "repo"}}, 3, false},
		{"same empty contradictory explicit", "known_empty", "open", 1, nil, []config.Target{{Owner: "example"}, {Owner: "new", Repo: "repo"}}, 2, false},
		{"same not configured contradicted", "not_configured", "open", 1, nil, []config.Target{{Owner: "example"}}, 1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := newSecurityQueryTestStore(t)
			if err := db.SaveConnectorInventory(ctx, ConnectorInventory{Source: "dependabot", Revision: 1, ValidFrom: at, ValidUntil: at.Add(time.Hour), State: tc.state, Targets: tc.targets}); err != nil {
				t.Fatal(err)
			}
			snapshot := config.Snapshot{Revision: tc.revision, Config: config.Config{Targets: tc.policy}}
			p, err := db.MonitoringCoverage(ctx, q, &snapshot, at.Add(time.Minute))
			if err != nil || p.InventoryState != tc.want || p.Total != tc.wantTotal {
				t.Fatalf("projection %s %d %v", p.InventoryState, p.Total, err)
			}
			if tc.wantRate {
				if len(p.Groups) != 1 || p.Groups[0].TargetDenominator == nil || *p.Groups[0].TargetDenominator != 1 || p.Groups[0].VerifiedTargets == nil || *p.Groups[0].VerifiedTargets != 0 || p.Groups[0].CoverageRate == nil || *p.Groups[0].CoverageRate != 0 {
					t.Fatal("known enumeration/zero verified count lost")
				}
				if p.Items[0].Status != "not_collected" || p.Items[0].ResultCount != nil {
					t.Fatal("uncollected is not zero")
				}
			} else {
				for _, g := range p.Groups {
					if g.TargetDenominator != nil || g.CoverageRate != nil {
						t.Fatal("denominator not proven")
					}
				}
			}
			if tc.want == "known_empty" && p.MonitoringSummary(snapshot.Config.Targets) != "設定対象なし（収集結果ではありません）" {
				t.Fatal("empty enumeration confused with zero findings")
			}
			raw, err := db.QueryConnectorCoverage(ctx, q)
			if err != nil || raw.InventoryState != tc.state || raw.Total != len(tc.targets) {
				t.Fatal("recorded inventory mutated")
			}
		})
	}
}
