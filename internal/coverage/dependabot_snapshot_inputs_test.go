package coverage

import (
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/config"
	"github.com/g-kari/dependabot-alert-notice/internal/model"
)

func TestDependabotInputsFromSnapshotNilAndKnownEmpty(t *testing.T) {
	missing, lookup, err := DependabotInputsFromSnapshot(nil)
	if err != nil || missing != nil || lookup != nil {
		t.Fatalf("unavailable must stay unknown: %v, %v, %v", missing, lookup, err)
	}
	known, lookup, err := DependabotInputsFromSnapshot(&config.Snapshot{Revision: 4})
	if err != nil || known == nil || known.Revision != 4 || known.ExplicitScopes == nil ||
		lookup == nil || len(known.ExplicitScopes) != 0 || len(lookup) != 0 || known.HasOwnerWideScopes {
		t.Fatalf("known empty lost: %#v, %#v, %v", known, lookup, err)
	}
}

func TestDependabotInputsFromSnapshotFiltersPolicyAndKeepsAmbiguity(t *testing.T) {
	snapshot := &config.Snapshot{Revision: 12, Config: config.Config{Targets: []config.Target{
		{Owner: "Org", Excludes: []string{"private"}},
		{Owner: "Org", Repo: "Private"},
		{Owner: "Team", Repo: "Core"},
		{Owner: "team", Repo: "core"},
		{Owner: "Org", Repo: "Widgets"},
		{Owner: "Org", Repo: "Widgets"},
		{Owner: "Other", Repo: "SelfBlocked", Excludes: []string{"selfblocked"}},
	}}}
	inventory, lookup, err := DependabotInputsFromSnapshot(snapshot)
	expected := []string{"Org/Widgets", "Team/Core", "team/core"}
	if err != nil || inventory == nil || !inventory.HasOwnerWideScopes || inventory.Revision != 12 ||
		!reflect.DeepEqual(inventory.ExplicitScopes, expected) || !reflect.DeepEqual(lookup, []string{"Org/Widgets"}) {
		t.Fatalf("wrong inventory or exact lookup: %#v, %#v, %v", inventory, lookup, err)
	}
	// Do not treat even a retained full receipt as a verified scan.
	at := time.Date(2026, 12, 14, 13, 0, 0, 0, time.UTC)
	history := &AttemptHistory{Runs: []model.IngestRun{{
		ID: "00000000-0000-4000-8000-000000000001", Connector: "dependabot", Scope: "Org/Widgets",
		StartedAt: at, FinishedAt: &at, Result: model.IngestResultSuccess, Coverage: model.IngestCoverageFull,
	}}}
	got, err := Project(inventory, history, at)
	if err != nil || got.ConfiguredScopes != nil || got.ExplicitScopes == nil || *got.ExplicitScopes != 2 ||
		got.VerifiedScannedScopes != nil || got.CoverageRate != nil || got.InventoryState != InventoryOwnerScopeOpen ||
		len(got.Repositories) != 2 || got.Repositories[0].AttemptState != AttemptRecordedFull ||
		got.Repositories[1].AttemptState != AttemptAmbiguousScope || got.Repositories[1].LatestAttempt != nil {
		t.Fatalf("unresolved owner or ambiguous receipt was overstated: %#v, %v", got, err)
	}
}

func TestDependabotInputsFromSnapshotRevisionsAreDetached(t *testing.T) {
	old := &config.Snapshot{Revision: 1, Config: config.Config{Targets: []config.Target{{Owner: "org", Repo: "old"}}}}
	next := &config.Snapshot{Revision: 2, Config: config.Config{Targets: []config.Target{{Owner: "org", Repo: "new"}}}}
	previous, previousScopes, err := DependabotInputsFromSnapshot(old)
	if err != nil || previous == nil {
		t.Fatalf("old inventory: %v", err)
	}
	current, currentScopes, err := DependabotInputsFromSnapshot(next)
	if err != nil || current == nil || current.Revision != 2 || previous.Revision != 1 ||
		!reflect.DeepEqual(currentScopes, []string{"org/new"}) || !reflect.DeepEqual(previousScopes, []string{"org/old"}) {
		t.Fatalf("revisions mixed: %#v, %#v, %v", previous, current, err)
	}
	next.Config.Targets[0].Repo = "changed"
	currentScopes[0] = "org/replaced"
	if current.ExplicitScopes[0] != "org/new" {
		t.Fatalf("returned projection is not detached: %#v", current)
	}
}

func TestDependabotInputsFromSnapshotDoesNotReturnPartialInventory(t *testing.T) {
	for _, invalid := range []config.Target{
		{Owner: "org", Repo: " "},
		{Owner: "org", Repo: ".."},
		{Owner: "org", Repo: "unsafe/private"},
		{Owner: " invalid-marker "},
	} {
		snapshot := &config.Snapshot{Config: config.Config{Targets: []config.Target{{Owner: "org", Repo: "safe"}, invalid}}}
		inventory, lookup, err := DependabotInputsFromSnapshot(snapshot)
		if err == nil || !strings.Contains(err.Error(), "position 2") || strings.Contains(err.Error(), "invalid-marker") || inventory != nil || lookup != nil {
			t.Fatalf("malformed target yielded partially known inventory or raw input: %#v, %#v, %v", inventory, lookup, err)
		}
	}
}
