package coverage

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/config"
	"github.com/g-kari/dependabot-alert-notice/internal/model"
)

type testDependabotReader func(context.Context, []string, time.Time) ([]model.IngestRun, error)

func (f testDependabotReader) ReadConfiguredDependabotAttempts(ctx context.Context, scopes []string, asOf time.Time) ([]model.IngestRun, error) {
	return f(ctx, scopes, asOf)
}

func TestProjectConfiguredDependabotReadsOneExactSubset(t *testing.T) {
	at := time.Date(2026, 12, 14, 13, 0, 0, 0, time.UTC)
	snapshot := &config.Snapshot{Revision: 45, Config: config.Config{Targets: []config.Target{
		{Owner: "Team", Repo: "Allowed"}, {Owner: "Team", Excludes: []string{"hidden"}},
		{Owner: "Team", Repo: "Hidden"}, {Owner: "Team", Repo: "Unseen"},
	}}}
	calls := 0
	reader := testDependabotReader(func(_ context.Context, scopes []string, asOf time.Time) ([]model.IngestRun, error) {
		calls++
		if !reflect.DeepEqual(scopes, []string{"Team/Allowed", "Team/Unseen"}) || !asOf.Equal(at) {
			t.Fatalf("unexpected lookup scopes or cutoff: %v %s", scopes, asOf)
		}
		return []model.IngestRun{{
			ID: "00000000-0000-4000-8000-000000000001", Connector: "dependabot", Scope: "Team/Allowed",
			StartedAt: at, FinishedAt: &at, Result: model.IngestResultSuccess, Coverage: model.IngestCoverageFull,
		}}, nil
	})
	got, err := ProjectConfiguredDependabot(context.Background(), snapshot, reader, at)
	if err != nil || calls != 1 || got.ConfigRevision == nil || *got.ConfigRevision != 45 ||
		got.ConfiguredScopes != nil || got.VerifiedScannedScopes != nil || got.CoverageRate != nil || len(got.Repositories) != 2 ||
		got.Repositories[0].AttemptState != AttemptRecordedFull || got.Repositories[1].AttemptState != AttemptNotRecorded {
		t.Fatalf("projection used a wrong denominator, lookup, or state: %#v, %v (calls %d)", got, err, calls)
	}
}

func TestProjectConfiguredDependabotIncompleteReadCannotLookEmpty(t *testing.T) {
	at := time.Date(2026, 12, 14, 13, 0, 0, 0, time.UTC)
	snapshot := &config.Snapshot{Revision: 2, Config: config.Config{Targets: []config.Target{{Owner: "Org", Repo: "Repo"}}}}
	readErr := errors.New("simulated unavailable DB")
	for _, failure := range []error{nil, readErr} {
		reader := testDependabotReader(func(_ context.Context, _ []string, _ time.Time) ([]model.IngestRun, error) {
			return nil, failure
		})
		out, err := ProjectConfiguredDependabot(context.Background(), snapshot, reader, at)
		if err == nil || (failure != nil && !errors.Is(err, failure)) || len(out.Repositories) != 1 ||
			out.Repositories[0].AttemptState != AttemptHistoryUnavailable || out.Repositories[0].LatestAttempt != nil ||
			out.CoverageRate != nil {
			t.Fatalf("incomplete data became empty or usable: %#v, %v", out, err)
		}
	}
}

func TestProjectConfiguredDependabotSkipsLookupWithoutInventory(t *testing.T) {
	at := time.Date(2026, 12, 14, 13, 0, 0, 0, time.UTC)
	reader := testDependabotReader(func(_ context.Context, _ []string, _ time.Time) ([]model.IngestRun, error) {
		t.Fatal("lookup performed without any unambiguous configured repository")
		return nil, nil
	})
	for _, tc := range []struct {
		settings *config.Snapshot
		state    InventoryState
	}{
		{nil, InventoryUnavailable},
		{&config.Snapshot{}, InventoryKnownEmpty},
	} {
		got, err := ProjectConfiguredDependabot(context.Background(), tc.settings, reader, at)
		if err != nil || got.InventoryState != tc.state {
			t.Fatalf("wrong result without configured repositories: %#v, %v", got, err)
		}
	}
}
