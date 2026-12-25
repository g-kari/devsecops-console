package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"regexp"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/g-kari/dependabot-alert-notice/internal/model"
)

var (
	ErrInvalidDeploymentBinding      = errors.New("deployment binding: invalid input")
	ErrDeploymentBindingConflict     = errors.New("deployment binding: revision conflict")
	ErrDeploymentBindingUnauthorized = errors.New("deployment binding: authorization required")

	cloudflareBindingHex32  = regexp.MustCompile("^[0-9a-f]{32}$")
	cloudflareBindingTarget = regexp.MustCompile("^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$")
)

const maxCloudflareDeploymentBindingList = 100

// CloudflareDeploymentBinding is explicitly configured metadata scope for one
// existing asset and environment. It contains no token or arbitrary URL. A
// disabled row is retained for revisioned reconfiguration, never collected.
type CloudflareDeploymentBinding struct {
	Identity     model.DeploymentIdentity
	WorkerTag    string
	Enabled      bool
	Revision     int64
	ConfiguredAt time.Time
}

// CloudflareDeploymentBindingPage is a bounded, exact asset snapshot. Incomplete
// pages must not be treated as the full collection registry.
type CloudflareDeploymentBindingPage struct {
	Bindings []CloudflareDeploymentBinding
	Complete bool
}

func validBindingText(s string) bool {
	if !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return false
		}
	}
	return true
}

func validateCloudflareBindingIdentity(id model.DeploymentIdentity) error {
	if id.Provider != "cloudflare" || !cloudflareBindingHex32.MatchString(id.Account) ||
		!cloudflareBindingTarget.MatchString(id.Target) || !validBindingText(id.AssetID) ||
		!validBindingText(id.Environment) {
		return ErrInvalidDeploymentBinding
	}
	// Reuse the shared model's exact identity constraints (including repository
	// format and label length). This is validation only, never an observation.
	if _, err := model.ProjectDeployment(id, true, nil, nil, nil, time.Unix(1, 0), time.Minute); err != nil {
		return ErrInvalidDeploymentBinding
	}
	return nil
}

func validateCloudflareBindingKey(assetID, environment string) error {
	if !validBindingText(assetID) || !validBindingText(environment) {
		return ErrInvalidDeploymentBinding
	}
	_, err := model.ProjectDeployment(model.DeploymentIdentity{AssetID: assetID, Repository: "unused/unused", Environment: environment}, false, nil, nil, nil, time.Unix(1, 0), time.Minute)
	if err != nil {
		return ErrInvalidDeploymentBinding
	}
	return nil
}

func validateCloudflareBinding(b CloudflareDeploymentBinding) error {
	if err := validateCloudflareBindingIdentity(b.Identity); err != nil {
		return err
	}
	if b.Revision < 0 || (b.WorkerTag != "" && !cloudflareBindingHex32.MatchString(b.WorkerTag)) {
		return ErrInvalidDeploymentBinding
	}
	return nil
}

type bindingScanner interface {
	Scan(...any) error
}

func scanCloudflareBinding(row bindingScanner) (CloudflareDeploymentBinding, error) {
	var b CloudflareDeploymentBinding
	var configuredAt string
	b.Identity.Provider = "cloudflare"
	if err := row.Scan(&b.Revision, &b.Identity.AssetID, &b.Identity.Repository, &b.Identity.Environment,
		&b.Identity.Account, &b.Identity.Target, &b.WorkerTag, &b.Enabled, &configuredAt); err != nil {
		return CloudflareDeploymentBinding{}, err
	}
	at, err := time.Parse(time.RFC3339Nano, configuredAt)
	if err != nil || at.IsZero() || at.UTC().Format(time.RFC3339Nano) != configuredAt {
		return CloudflareDeploymentBinding{}, errors.New("deployment binding: invalid stored configuration time")
	}
	b.ConfiguredAt = at.UTC()
	if err := validateCloudflareBinding(b); err != nil || b.Revision <= 0 {
		return CloudflareDeploymentBinding{}, errors.New("deployment binding: invalid stored configuration")
	}
	return b, nil
}

const cloudflareBindingColumns = "revision,asset_id,repository,environment,account,target,worker_tag,enabled,configured_at"

func readCloudflareBinding(ctx context.Context, tx *sql.Tx, assetID, environment string) (*CloudflareDeploymentBinding, error) {
	row := tx.QueryRowContext(ctx, "SELECT "+cloudflareBindingColumns+" FROM asset_cloudflare_deployment_bindings WHERE asset_id=? AND environment=?", assetID, environment)
	b, err := scanCloudflareBinding(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read deployment binding: %w", err)
	}
	return &b, nil
}

// GetCloudflareDeploymentBinding reads the current exact asset/environment
// configuration, including a disabled tombstone. Missing never falls back to
// an observation or another asset/environment. The caller must be authorized
// to read this asset before exposing the result to a user.
func (s *Store) GetCloudflareDeploymentBinding(ctx context.Context, assetID, environment string) (*CloudflareDeploymentBinding, error) {
	if err := validateCloudflareBindingKey(assetID, environment); err != nil {
		return nil, err
	}
	if err := s.lockSummaryRead(ctx); err != nil {
		return nil, fmt.Errorf("wait for deployment binding read: %w", err)
	}
	defer s.mu.RUnlock()
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, fmt.Errorf("begin deployment binding read: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := ensureDeploymentAsset(ctx, tx, model.DeploymentIdentity{AssetID: assetID}); err != nil {
		return nil, err
	}
	return readCloudflareBinding(ctx, tx, assetID, environment)
}

// ListCloudflareDeploymentBindings reads at most limit bindings for one
// existing asset, ordered by environment. Disabled rows remain visible.
// Complete=false means the caller cannot infer that a target is unconfigured.
// The caller must enforce the authorized asset scope before display or use.
func (s *Store) ListCloudflareDeploymentBindings(ctx context.Context, assetID string, limit int) (CloudflareDeploymentBindingPage, error) {
	if err := validateCloudflareBindingKey(assetID, "unused"); err != nil || limit < 1 || limit > maxCloudflareDeploymentBindingList {
		return CloudflareDeploymentBindingPage{}, ErrInvalidDeploymentBinding
	}
	if err := s.lockSummaryRead(ctx); err != nil {
		return CloudflareDeploymentBindingPage{}, fmt.Errorf("wait for deployment binding list: %w", err)
	}
	defer s.mu.RUnlock()
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return CloudflareDeploymentBindingPage{}, fmt.Errorf("begin deployment binding list: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := ensureDeploymentAsset(ctx, tx, model.DeploymentIdentity{AssetID: assetID}); err != nil {
		return CloudflareDeploymentBindingPage{}, err
	}
	rows, err := tx.QueryContext(ctx, "SELECT "+cloudflareBindingColumns+" FROM asset_cloudflare_deployment_bindings WHERE asset_id=? ORDER BY environment LIMIT ?", assetID, limit+1)
	if err != nil {
		return CloudflareDeploymentBindingPage{}, fmt.Errorf("list deployment bindings: %w", err)
	}
	defer func() { _ = rows.Close() }()
	page := CloudflareDeploymentBindingPage{Complete: true, Bindings: make([]CloudflareDeploymentBinding, 0, limit)}
	for rows.Next() {
		b, err := scanCloudflareBinding(rows)
		if err != nil {
			return CloudflareDeploymentBindingPage{}, fmt.Errorf("scan deployment binding: %w", err)
		}
		if len(page.Bindings) == limit {
			page.Complete = false
			break
		}
		page.Bindings = append(page.Bindings, b)
	}
	if err := rows.Err(); err != nil {
		return CloudflareDeploymentBindingPage{}, fmt.Errorf("read deployment binding list: %w", err)
	}
	return page, nil
}

// SaveCloudflareDeploymentBinding creates an explicitly approved scope at
// revision zero or replaces the exact current revision. The caller MUST supply
// an authenticated administrator's fresh scope recheck, not a user-controlled
// or unconditional callback. It runs under the write lock and transaction, must not call back
// into Store, and authorizes the complete candidate identity before mutation.
// A retarget also requires authorization for the prior exact identity.
// This persistence API does not create credentials, network clients, or grants.
// Disabling retains the scope and history; it cannot simultaneously retarget.
// ConfiguredAt is assigned from the server UTC clock, never supplied by the
// caller. It helps distinguish observations that predate the current revision,
// but is not a substitute for collection's own enabled-revision recheck.
// Future collection must never use a stale registry snapshot as authorization.
func (s *Store) SaveCloudflareDeploymentBinding(ctx context.Context, candidate CloudflareDeploymentBinding, recheck func(context.Context, model.DeploymentIdentity) error) (CloudflareDeploymentBinding, error) {
	if err := validateCloudflareBinding(candidate); err != nil || (!candidate.Enabled && candidate.Revision == 0) {
		return CloudflareDeploymentBinding{}, ErrInvalidDeploymentBinding
	}
	if recheck == nil {
		return CloudflareDeploymentBinding{}, ErrDeploymentBindingUnauthorized
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return CloudflareDeploymentBinding{}, fmt.Errorf("begin deployment binding write: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	id := candidate.Identity
	if err := recheck(ctx, id); err != nil {
		return CloudflareDeploymentBinding{}, ErrDeploymentBindingUnauthorized
	}
	if err := ctx.Err(); err != nil {
		return CloudflareDeploymentBinding{}, err
	}
	if err := ensureDeploymentAsset(ctx, tx, id); err != nil {
		return CloudflareDeploymentBinding{}, err
	}
	old, err := readCloudflareBinding(ctx, tx, id.AssetID, id.Environment)
	if err != nil {
		return CloudflareDeploymentBinding{}, err
	}
	if (old == nil && candidate.Revision != 0) || (old != nil && old.Revision != candidate.Revision) {
		return CloudflareDeploymentBinding{}, ErrDeploymentBindingConflict
	}
	if old != nil && old.Identity != id {
		if err := recheck(ctx, old.Identity); err != nil {
			return CloudflareDeploymentBinding{}, ErrDeploymentBindingUnauthorized
		}
		if err := ctx.Err(); err != nil {
			return CloudflareDeploymentBinding{}, err
		}
	}
	candidate.ConfiguredAt = time.Now().UTC()
	if old != nil && !candidate.ConfiguredAt.After(old.ConfiguredAt) {
		return CloudflareDeploymentBinding{}, errors.New("deployment binding: configuration clock did not advance")
	}
	if old != nil {
		if !candidate.Enabled && (old.Identity != id || old.WorkerTag != candidate.WorkerTag) {
			return CloudflareDeploymentBinding{}, ErrInvalidDeploymentBinding
		}
		n, err := tx.ExecContext(ctx, "DELETE FROM asset_cloudflare_deployment_bindings WHERE asset_id=? AND environment=? AND revision=?", id.AssetID, id.Environment, candidate.Revision)
		if err != nil {
			return CloudflareDeploymentBinding{}, fmt.Errorf("replace deployment binding: %w", err)
		}
		affected, err := n.RowsAffected()
		if err != nil {
			return CloudflareDeploymentBinding{}, fmt.Errorf("count replaced deployment binding: %w", err)
		}
		if affected != 1 {
			return CloudflareDeploymentBinding{}, ErrDeploymentBindingConflict
		}
	}
	result, err := tx.ExecContext(ctx, `INSERT INTO asset_cloudflare_deployment_bindings(asset_id,repository,environment,account,target,worker_tag,enabled,configured_at)
		VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(asset_id,environment) DO NOTHING`, id.AssetID, id.Repository, id.Environment, id.Account, id.Target, candidate.WorkerTag, candidate.Enabled, candidate.ConfiguredAt.Format(time.RFC3339Nano))
	if err != nil {
		return CloudflareDeploymentBinding{}, fmt.Errorf("write deployment binding: %w", err)
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return CloudflareDeploymentBinding{}, fmt.Errorf("count written deployment binding: %w", err)
	}
	if affected != 1 {
		return CloudflareDeploymentBinding{}, ErrDeploymentBindingConflict
	}
	candidate.Revision, err = result.LastInsertId()
	if err != nil {
		return CloudflareDeploymentBinding{}, fmt.Errorf("read saved deployment binding revision: %w", err)
	}
	if candidate.Revision <= 0 {
		return CloudflareDeploymentBinding{}, errors.New("deployment binding: missing saved revision")
	}
	if err := tx.Commit(); err != nil {
		return CloudflareDeploymentBinding{}, fmt.Errorf("commit deployment binding: %w", err)
	}
	return candidate, nil
}
