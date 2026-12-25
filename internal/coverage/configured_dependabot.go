package coverage

import (
	"context"
	"fmt"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/config"
	"github.com/g-kari/dependabot-alert-notice/internal/model"
)

// DependabotAttemptReader supplies an all-or-nothing read for the exact scopes
// passed by the projection. A non-nil empty slice is a successful empty read.
type DependabotAttemptReader interface {
	ReadConfiguredDependabotAttempts(context.Context, []string, time.Time) ([]model.IngestRun, error)
}

// ProjectConfiguredDependabot combines one detached settings snapshot with one
// bounded history read. A fallback projection can accompany a receipt-read
// error: configured scopes remain known, but their history is unavailable.
// It never interprets a recorded result as proof of current authorized coverage.
func ProjectConfiguredDependabot(ctx context.Context, snapshot *config.Snapshot, reader DependabotAttemptReader, asOf time.Time) (Projection, error) {
	if err := ctx.Err(); err != nil {
		return Projection{}, fmt.Errorf("project configured Dependabot: %w", err)
	}
	inventory, scopes, err := DependabotInputsFromSnapshot(snapshot)
	if err != nil {
		return Projection{}, fmt.Errorf("configure Dependabot projection: %w", err)
	}
	fallback, err := Project(inventory, nil, asOf)
	if err != nil || len(scopes) == 0 {
		return fallback, err
	}
	if reader == nil {
		return fallback, fmt.Errorf("read Dependabot projection history: reader unavailable")
	}
	runs, err := reader.ReadConfiguredDependabotAttempts(ctx, scopes, asOf)
	if cancelErr := ctx.Err(); cancelErr != nil {
		return Projection{}, fmt.Errorf("read Dependabot projection history: %w", cancelErr)
	}
	if err != nil {
		return fallback, fmt.Errorf("read Dependabot projection history: %w", err)
	}
	if runs == nil {
		return fallback, fmt.Errorf("read Dependabot projection history: incomplete result")
	}
	data, err := Project(inventory, &AttemptHistory{Runs: runs}, asOf)
	if err != nil {
		return fallback, fmt.Errorf("use Dependabot projection history: %w", err)
	}
	return data, nil
}
