package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/model"
)

const maxConfiguredDependabotScopes = 250

// ErrConfiguredDependabotScopeLimit indicates that the complete read exceeds its budget.
var ErrConfiguredDependabotScopeLimit = errors.New("configured Dependabot scope read exceeds limit")

var (
	configuredDependabotOwner = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]{0,38}$`)
	configuredDependabotRepo  = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,100}$`)
)

// ReadConfiguredDependabotAttempts reads the latest retained attempt per exact scope
// in one snapshot. The caller supplies an already policy-filtered list of
// unambiguous repository scopes from one configuration revision, never HTTP input.
// The slice and its order belong to the caller and must not be mutated concurrently.
// Nil input is unavailable configuration, not an explicitly empty inventory.
// A non-nil empty result means the complete read found no retained attempts. On
// any error, the result is nil, never the partial result from preceding scopes.
// Returned records have no receipt payload, cursor, error text, or liveness claim.
// These are historical receipts, not proof that the current authentication or
// policy produced them. This is not a history-at-asOf query; projection handles
// future receipts separately.
func (s *Store) ReadConfiguredDependabotAttempts(ctx context.Context, exactScopes []string, asOf time.Time) ([]model.IngestRun, error) {
	if exactScopes == nil {
		return nil, fmt.Errorf("read configured Dependabot attempts: scope inventory unavailable")
	}
	if len(exactScopes) > maxConfiguredDependabotScopes {
		return nil, ErrConfiguredDependabotScopeLimit
	}
	if !securityTime(asOf) || !securityTime(asOf.UTC()) {
		return nil, fmt.Errorf("read configured Dependabot attempts: invalid as-of time")
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("read configured Dependabot attempts: %w", err)
	}
	seen := make(map[string]struct{}, len(exactScopes))
	for i, scope := range exactScopes {
		owner, repo, ok := strings.Cut(scope, "/")
		if !ok || !configuredDependabotOwner.MatchString(owner) || !configuredDependabotRepo.MatchString(repo) || repo == "." || repo == ".." {
			return nil, fmt.Errorf("read configured Dependabot attempts: scope %d is not owner/repo", i+1)
		}
		key := strings.ToLower(scope)
		if _, exists := seen[key]; exists {
			return nil, fmt.Errorf("read configured Dependabot attempts: scope %d is duplicated or ambiguous", i+1)
		}
		seen[key] = struct{}{}
	}
	runs := make([]model.IngestRun, 0, len(exactScopes))
	if len(exactScopes) == 0 {
		return runs, nil
	}

	s.mu.RLock()
	defer s.mu.RUnlock()
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, fmt.Errorf("begin configured Dependabot attempt read: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	const source = "dependabot"
	for i, scope := range exactScopes {
		latest, err := readConnectorRun(ctx, tx, source, scope, false, asOf)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("read configured Dependabot attempt %d: %w", i+1, err)
		}
		runs = append(runs, model.IngestRun{
			ID: latest.ID, Connector: source, Scope: scope, StartedAt: latest.StartedAt,
			FinishedAt: latest.FinishedAt, Result: latest.Result, Coverage: latest.Coverage,
		})
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("finish configured Dependabot attempt read: %w", err)
	}
	return runs, nil
}
