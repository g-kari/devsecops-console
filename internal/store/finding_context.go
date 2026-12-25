package store

import (
	"context"
	"database/sql"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/g-kari/dependabot-alert-notice/internal/model"
)

//go:embed migrations/012_finding_context.sql
var findingContextSchema string

// ErrFindingContextConflict indicates that a newer entry exists or the entry was removed.
var ErrFindingContextConflict = errors.New("finding context revision conflict")

// ErrInvalidFindingContext indicates invalid operator input.
var ErrInvalidFindingContext = errors.New("invalid finding context")

// FindingContext describes a manually recorded deployment for one finding.
// Revision zero identifies an unsaved environment name. AssetID is read-only.
type FindingContext struct {
	FindingID       string
	AssetID         string
	Environment     string
	DeployedVersion string
	Exposure        string
	Revision        int64
}

// FindingContexts lists environments per finding in one snapshot. Only names
// are shared across the same asset. Versions and exposure belong to one finding.
func (s *Store) FindingContexts(ctx context.Context, ids []string) (map[string][]FindingContext, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return readFindingContexts(ctx, s.db, ids)
}

type findingContextReader interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}

func readFindingContexts(ctx context.Context, db findingContextReader, ids []string) (map[string][]FindingContext, error) {
	result := make(map[string][]FindingContext)
	if len(ids) == 0 {
		return result, nil
	}
	encoded, err := json.Marshal(ids)
	if err != nil {
		return nil, fmt.Errorf("encode finding context IDs: %w", err)
	}
	rows, err := db.QueryContext(ctx, `
		WITH requested AS (
			SELECT id, asset_id FROM findings WHERE id IN (SELECT value FROM json_each(?))
		), names AS (
			SELECT DISTINCT asset_id, environment FROM finding_contexts
			WHERE asset_id IN (SELECT asset_id FROM requested)
		)
		SELECT f.id, f.asset_id, n.environment, COALESCE(c.deployed_version, ''),
		       COALESCE(c.exposure, ''), COALESCE(c.revision, 0)
		FROM requested f JOIN names n ON n.asset_id = f.asset_id
		LEFT JOIN finding_contexts c ON c.finding_id = f.id
			AND c.asset_id = f.asset_id AND c.environment = n.environment
		ORDER BY f.id, n.environment`, string(encoded))
	if err != nil {
		return nil, fmt.Errorf("query finding contexts: %w", err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var c FindingContext
		if err := rows.Scan(&c.FindingID, &c.AssetID, &c.Environment, &c.DeployedVersion, &c.Exposure, &c.Revision); err != nil {
			return nil, fmt.Errorf("scan finding context: %w", err)
		}
		result[c.FindingID] = append(result[c.FindingID], c)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read finding contexts: %w", err)
	}
	return result, nil
}

// SaveFindingContext creates an entry at revision zero or replaces a matching revision.
func (s *Store) SaveFindingContext(ctx context.Context, c FindingContext) error {
	return s.writeFindingContext(ctx, c, false, nil)
}

// DeleteFindingContext removes only the specified environment and revision.
func (s *Store) DeleteFindingContext(ctx context.Context, c FindingContext) error {
	return s.writeFindingContext(ctx, c, true, nil)
}

// FindingContextAudit binds a write to a server-side authorization decision.
// Recheck must confirm the stored Asset and current grant, returning trusted
// time. It runs under the write lock and must never call back into the store.
type FindingContextAudit struct {
	DecisionID, ActorDigest string
	Recheck                 func(assetID string) (time.Time, error)
}

// WriteAuditedFindingContext commits the protected edit and an append-only
// receipt in one transaction. The ordinary local editor retains its own path.
func (s *Store) WriteAuditedFindingContext(ctx context.Context, c FindingContext, remove bool, audit FindingContextAudit) error {
	if !securityDigest(audit.DecisionID) || !securityDigest(audit.ActorDigest) || audit.Recheck == nil {
		return errors.New("missing finding context authorization")
	}
	return s.writeFindingContext(ctx, c, remove, &audit)
}

func (s *Store) writeFindingContext(ctx context.Context, c FindingContext, remove bool, audit *FindingContextAudit) error {
	if strings.TrimSpace(c.FindingID) == "" || !validSecurityQueryText(c.FindingID, 128) || c.Revision < 0 || (remove && c.Revision == 0) {
		return ErrInvalidFindingContext
	}
	for _, value := range []string{c.Environment, c.DeployedVersion} {
		if !utf8.ValidString(value) || strings.ContainsFunc(value, unicode.IsControl) {
			return ErrInvalidFindingContext
		}
	}
	c.Environment = strings.TrimSpace(c.Environment)
	c.DeployedVersion = strings.TrimSpace(c.DeployedVersion)
	if c.Environment == "" || utf8.RuneCountInString(c.Environment) > 64 || utf8.RuneCountInString(c.DeployedVersion) > 128 {
		return ErrInvalidFindingContext
	}
	switch c.Exposure {
	case "", "public", "internal", "private":
	default:
		return ErrInvalidFindingContext
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin finding context write: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	err = tx.QueryRowContext(ctx, "SELECT asset_id FROM findings WHERE id = ?", c.FindingID).Scan(&c.AssetID)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrFindingNotFound
	}
	if err != nil {
		return fmt.Errorf("look up finding context asset: %w", err)
	}

	// Replace inside the transaction so AUTOINCREMENT never reuses a
	// revision held by a form opened before a delete and subsequent create.
	if c.Revision > 0 {
		err = changeFindingContext(ctx, tx, `DELETE FROM finding_contexts
			WHERE finding_id = ? AND environment = ? AND revision = ?`, c.FindingID, c.Environment, c.Revision)
		if err != nil {
			return fmt.Errorf("remove previous finding context: %w", err)
		}
	}
	if !remove {
		err = changeFindingContext(ctx, tx, `INSERT INTO finding_contexts
			(finding_id, asset_id, environment, deployed_version, exposure)
			VALUES (?, ?, ?, ?, ?) ON CONFLICT(finding_id, environment) DO NOTHING`,
			c.FindingID, c.AssetID, c.Environment, c.DeployedVersion, c.Exposure)
		if err != nil {
			return fmt.Errorf("insert finding context: %w", err)
		}
	}
	if audit != nil {
		if err := audit.appendReceipt(ctx, tx, c, remove); err != nil {
			return fmt.Errorf("audit finding context: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit finding context: %w", err)
	}
	return nil
}

func (a FindingContextAudit) appendReceipt(ctx context.Context, tx *sql.Tx, c FindingContext, remove bool) error {
	kind := "finding.context_deleted"
	var revision int64
	if !remove {
		kind = "finding.context_saved"
		err := tx.QueryRowContext(ctx, `SELECT revision FROM finding_contexts
			WHERE finding_id=? AND asset_id=? AND environment=?`, c.FindingID, c.AssetID, c.Environment).Scan(&revision)
		if err != nil {
			return fmt.Errorf("read saved revision: %w", err)
		}
	}
	at, err := a.Recheck(c.AssetID)
	if err != nil {
		return fmt.Errorf("recheck finding access: %w", err)
	}
	if at.IsZero() {
		return errors.New("missing finding change time")
	}
	e := model.Event{ID: a.DecisionID, EntityID: c.FindingID, EventType: kind, Actor: "web:" + a.ActorDigest,
		Timestamp: at.UTC(), BeforeRef: strconv.FormatInt(c.Revision, 10), AfterRef: strconv.FormatInt(revision, 10)}
	body, err := json.Marshal(e)
	if err != nil {
		return fmt.Errorf("encode finding context event: %w", err)
	}
	return changeFindingContext(ctx, tx, `INSERT INTO events(id,entity_id,event_type,actor,timestamp,before_ref,after_ref,body_json)
		VALUES(?,?,?,?,?,?,?,?)`, e.ID, e.EntityID, e.EventType, e.Actor, e.Timestamp.Format(time.RFC3339Nano), e.BeforeRef, e.AfterRef, string(body))
}

func changeFindingContext(ctx context.Context, tx *sql.Tx, query string, args ...any) error {
	result, err := tx.ExecContext(ctx, query, args...)
	if err != nil {
		return fmt.Errorf("write finding context: %w", err)
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("count changed finding contexts: %w", err)
	}
	if changed != 1 {
		return ErrFindingContextConflict
	}
	return nil
}
