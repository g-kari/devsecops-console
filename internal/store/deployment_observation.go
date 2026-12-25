package store

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/model"
)

var (
	ErrDeploymentAssetMissing        = errors.New("deployment observation: asset not found")
	ErrDeploymentObservationConflict = errors.New("deployment observation: stale or conflicting attempt")
)

const maxDeploymentObservationBytes = 256 * 1024

// Only normalized, bounded metadata is persisted. The caller must obtain the
// complete identity from an authenticated, explicitly configured asset binding;
// this store neither configures a destination nor collects provider data.
type deploymentObservationRow struct {
	LatestFetch    model.DeploymentFetch     `json:"latest_fetch"`
	LastSuccessful *model.DeploymentSnapshot `json:"last_successful,omitempty"`
}

func deploymentBindingArgs(id model.DeploymentIdentity) []any {
	return []any{id.AssetID, id.Repository, id.Environment, id.Provider, id.Account, id.Target}
}

func ensureDeploymentAsset(ctx context.Context, tx *sql.Tx, id model.DeploymentIdentity) error {
	var exists bool
	if err := tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM assets WHERE id=?)", id.AssetID).Scan(&exists); err != nil {
		return fmt.Errorf("check deployment asset: %w", err)
	}
	if !exists {
		return ErrDeploymentAssetMissing
	}
	return nil
}

func readDeploymentObservation(ctx context.Context, tx *sql.Tx, id model.DeploymentIdentity) (*deploymentObservationRow, error) {
	var body []byte
	err := tx.QueryRowContext(ctx, `SELECT body_json FROM asset_deployment_observations
		WHERE asset_id=? AND repository=? AND environment=? AND provider=? AND account=? AND target=?`, deploymentBindingArgs(id)...).Scan(&body)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read deployment observation: %w", err)
	}
	var row deploymentObservationRow
	if len(body) > maxDeploymentObservationBytes || json.Unmarshal(body, &row) != nil {
		return nil, errors.New("deployment observation: invalid stored metadata")
	}
	return &row, nil
}

// normalizeDeploymentRow makes semantically equal times and sorted versions
// compare identically on an idempotent replay. Projection has already cloned
// the supplied snapshot including its nested commit and traffic evidence.
func normalizeDeploymentRow(row deploymentObservationRow) deploymentObservationRow {
	row.LatestFetch.FinishedAt = row.LatestFetch.FinishedAt.UTC()
	if s := row.LastSuccessful; s != nil {
		s.ObservedAt = s.ObservedAt.UTC()
		s.DeployedAt = s.DeployedAt.UTC()
		for i := range s.Versions {
			if e := s.Versions[i].CommitEvidence; e != nil {
				e.ObservedAt = e.ObservedAt.UTC()
			}
		}
	}
	return row
}

func deploymentRowBytes(row deploymentObservationRow) ([]byte, error) {
	body, err := json.Marshal(normalizeDeploymentRow(row))
	if err != nil || len(body) > maxDeploymentObservationBytes {
		return nil, errors.New("deployment observation: invalid or oversized normalized metadata")
	}
	return body, nil
}

// RecordDeploymentObservation records a completed attempt for precisely one
// existing asset and configured environment/target. Empty and failed attempts
// keep the previous snapshot as historical evidence, never as current. Exact
// replays are idempotent, and older/conflicting results cannot replace a newer
// outcome. Neither the asset nor any finding or risk state is changed.
func (s *Store) RecordDeploymentObservation(ctx context.Context, id model.DeploymentIdentity, fetch model.DeploymentFetch, snapshot *model.DeploymentSnapshot, now time.Time) error {
	if fetch.Result != model.DeploymentFetchSuccess && snapshot != nil {
		return errors.New("deployment observation: only success supplies a snapshot")
	}
	if snapshot != nil && len(snapshot.Versions) > 256 {
		return errors.New("deployment observation: too many versions")
	}
	incoming, err := model.ProjectDeployment(id, true, snapshot, &fetch, nil, now, time.Minute)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin deployment observation: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := ensureDeploymentAsset(ctx, tx, id); err != nil {
		return err
	}
	old, err := readDeploymentObservation(ctx, tx, id)
	if err != nil {
		return err
	}
	row := deploymentObservationRow{LatestFetch: *incoming.LatestFetch, LastSuccessful: incoming.LastSuccessful}
	if old != nil {
		oldProjection, err := model.ProjectDeployment(id, true, old.LastSuccessful, &old.LatestFetch, nil, now, time.Minute)
		if err != nil {
			return errors.New("deployment observation: invalid previous metadata")
		}
		if fetch.FinishedAt.Before(old.LatestFetch.FinishedAt) {
			return ErrDeploymentObservationConflict
		}
		if fetch.Result != model.DeploymentFetchSuccess {
			row.LastSuccessful = oldProjection.LastSuccessful
		}
		if fetch.FinishedAt.Equal(old.LatestFetch.FinishedAt) {
			prior, err := deploymentRowBytes(deploymentObservationRow{LatestFetch: *oldProjection.LatestFetch, LastSuccessful: oldProjection.LastSuccessful})
			if err != nil {
				return err
			}
			next, err := deploymentRowBytes(row)
			if err != nil {
				return err
			}
			if !bytes.Equal(prior, next) {
				return ErrDeploymentObservationConflict
			}
			return nil
		}
	}
	// Revalidate a historical snapshot against the newer empty/failure clock.
	projection, err := model.ProjectDeployment(id, true, row.LastSuccessful, &row.LatestFetch, nil, now, time.Minute)
	if err != nil {
		return err
	}
	body, err := deploymentRowBytes(deploymentObservationRow{LatestFetch: *projection.LatestFetch, LastSuccessful: projection.LastSuccessful})
	if err != nil {
		return err
	}
	args := append(deploymentBindingArgs(id), string(body))
	if _, err := tx.ExecContext(ctx, `INSERT INTO asset_deployment_observations
		(asset_id,repository,environment,provider,account,target,body_json) VALUES(?,?,?,?,?,?,?)
		ON CONFLICT(asset_id,repository,environment,provider,account,target) DO UPDATE SET body_json=excluded.body_json`, args...); err != nil {
		return fmt.Errorf("persist deployment observation: %w", err)
	}
	return tx.Commit()
}

// QueryDeploymentObservation reads one exact configured target, including a
// missing observation. It cannot fall back to another target, environment,
// or repository, and performs no collection or writes.
func (s *Store) QueryDeploymentObservation(ctx context.Context, id model.DeploymentIdentity, now time.Time, maxAge time.Duration) (model.DeploymentProjection, error) {
	missing, err := model.ProjectDeployment(id, true, nil, nil, nil, now, maxAge)
	if err != nil {
		return model.DeploymentProjection{}, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return model.DeploymentProjection{}, fmt.Errorf("begin deployment observation query: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := ensureDeploymentAsset(ctx, tx, id); err != nil {
		return model.DeploymentProjection{}, err
	}
	row, err := readDeploymentObservation(ctx, tx, id)
	if err != nil {
		return model.DeploymentProjection{}, err
	}
	if row == nil {
		return missing, nil
	}
	return model.ProjectDeployment(id, true, row.LastSuccessful, &row.LatestFetch, nil, now, maxAge)
}
