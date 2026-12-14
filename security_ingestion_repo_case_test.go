package main

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/config"
	"github.com/g-kari/dependabot-alert-notice/internal/github"
	"github.com/g-kari/dependabot-alert-notice/internal/model"
	"github.com/g-kari/dependabot-alert-notice/internal/queue"
	"github.com/g-kari/dependabot-alert-notice/internal/store"
)

func TestDependabotOpenAlertsSurviveRepositoryCaseDifferences(t *testing.T) {
	for _, tc := range []struct {
		name          string
		target        config.Target
		completeScope string
		seenOwner     string
		seenRepo      string
		alsoMixed     bool
	}{
		{name: "same spelling", target: config.Target{Owner: "fixture", Repo: "api"}, completeScope: "fixture/api", seenOwner: "fixture", seenRepo: "api"},
		{name: "config differs from API", target: config.Target{Owner: "FIXTURE", Repo: "API"}, completeScope: "fixture/Api", seenOwner: "fixture", seenRepo: "api"},
		{name: "response spellings differ", target: config.Target{Owner: "fixture", Repo: "api"}, completeScope: "FIXTURE/API", seenOwner: "fixture", seenRepo: "api", alsoMixed: true},
		{name: "owner scope with explicit repository proof", target: config.Target{Owner: "fixture"}, completeScope: "FIXTURE/Api", seenOwner: "fixture", seenRepo: "Api"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			s, err := store.NewWithPath(filepath.Join(t.TempDir(), "fixture.sqlite"))
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = s.Close() }()
			first := model.Alert{Owner: tc.seenOwner, Repo: tc.seenRepo, Number: 1, Severity: model.SeverityHigh, PackageName: "open-one"}
			missing := model.Alert{Owner: "fixture", Repo: "api", Number: 2, Severity: model.SeverityHigh, PackageName: "absent"}
			sibling := model.Alert{Owner: "fixture", Repo: "api-other", Number: 2, Severity: model.SeverityHigh, PackageName: "other-repo"}
			initial := []model.Alert{first, missing, sibling}
			response := []model.Alert{first}
			if tc.alsoMixed {
				second := model.Alert{Owner: "FIXTURE", Repo: "API", Number: 3, Severity: model.SeverityHigh, PackageName: "open-three"}
				initial = append(initial, second)
				response = append(response, second)
			}
			ids := make(map[string]int, len(initial))
			for _, alert := range initial {
				record := &model.AlertRecord{Alert: alert, State: model.AlertStateApproved, EvalStatus: model.EvalStatusDone, NotifiedAt: time.Now().UTC()}
				if !s.SaveObserved(record) {
					t.Fatalf("seed fixture: %+v", alert)
				}
				ids[alert.PackageName] = record.Alert.ID
			}

			client := &ingestionFetchClient{result: github.FetchResult{Alerts: response, CompleteRepos: []string{tc.completeScope}}}
			cfg := &config.Config{Targets: []config.Target{tc.target}}
			handler := makeFetchHandler(cfg, client, s, queue.New(10, 1), nil, nil)
			if err := handler(ctx, queue.Job{Type: queue.JobFetchAlerts, Payload: tc.target}); err != nil {
				t.Fatal(err)
			}
			if client.calls != 1 {
				t.Fatalf("fixture fetch calls = %d, want 1", client.calls)
			}
			for pkg, id := range ids {
				r, err := s.Get(id)
				if err != nil || r == nil {
					t.Fatalf("legacy record %s missing: %v", pkg, err)
				}
				if got, want := r.ResolvedAt != nil, pkg == "absent"; got != want {
					t.Errorf("legacy record %s resolved = %v, want %v", pkg, got, want)
				}
			}
			findings, err := s.QueryFindings(ctx)
			if err != nil || len(findings) != len(initial) {
				t.Fatalf("findings = %+v, want %d distinct records: %v", findings, len(initial), err)
			}
			for _, f := range findings {
				want := model.SourceStatusActive
				if f.PackageName == "absent" {
					want = model.SourceStatusResolved
				}
				if f.SourceStatus != want {
					t.Errorf("finding %s state = %s, want %s", f.PackageName, f.SourceStatus, want)
				}
			}
		})
	}
}
