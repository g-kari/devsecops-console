package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/g-kari/dependabot-alert-notice/internal/adapter"
	"github.com/g-kari/dependabot-alert-notice/internal/model"
)

// SBOMResult identifies one immutable attempt and the other input used for matching.
// Observations counts new positive evidence, never outstanding or resolved issues.
type SBOMResult struct {
	RunID        string `json:"run_id"`
	PeerRunID    string `json:"peer_run_id,omitempty"`
	Stale        bool   `json:"stale"`
	Replay       bool   `json:"replay"`
	Observations int    `json:"observations"`
}

// SBOMRecord links the source snapshot and common finding observations by run ID.
type SBOMRecord struct {
	SBOMResult
	Update adapter.SBOMUpdate `json:"update"`
}

// SBOMCurrent separates the inventory and feed clocks. Nil components mean
// unknown membership. Only a complete, explicit empty list means zero components.
type SBOMCurrent struct {
	InventoryStatus string                  `json:"inventory_status"`
	InventoryRunID  string                  `json:"inventory_run_id"`
	FeedStatus      string                  `json:"feed_status"`
	FeedRunID       string                  `json:"feed_run_id"`
	Components      []adapter.SBOMComponent `json:"components"`
	EmbeddedMatches *int                    `json:"embedded_matches"`
	FeedMatches     *int                    `json:"feed_matches"`
}

func readSBOM(ctx context.Context, tx *sql.Tx, condition string, args ...any) (SBOMRecord, error) {
	var record SBOMRecord
	var body string
	err := tx.QueryRowContext(ctx, "SELECT body_json FROM sbom_updates WHERE "+condition, args...).Scan(&body)
	if errors.Is(err, sql.ErrNoRows) {
		return record, nil
	}
	if err != nil {
		return record, fmt.Errorf("read SBOM revision: %w", err)
	}
	if err := json.Unmarshal([]byte(body), &record); err != nil {
		return SBOMRecord{}, fmt.Errorf("decode SBOM revision: %w", err)
	}
	return record, nil
}

func latestSBOM(ctx context.Context, tx *sql.Tx, scope, kind string) (adapter.SBOMUpdate, error) {
	r, err := readSBOM(ctx, tx, "scope=? AND kind=? AND stale=0 ORDER BY rowid DESC LIMIT 1", scope, kind)
	if err != nil {
		return adapter.SBOMUpdate{}, err
	}
	if r.RunID == "" {
		r.Update.Status = "unknown"
	}
	return r.Update, nil
}

// The collection clock controls current availability. Independently, even a
// late or partial report establishes a source, version and generation time.
func staleSBOM(ctx context.Context, tx *sql.Tx, u adapter.SBOMUpdate) (bool, error) {
	current, err := latestSBOM(ctx, tx, u.Scope, u.Kind)
	if err != nil {
		return false, err
	}
	late := u.ObservedAt.Before(current.ObservedAt)
	if u.Version == 0 {
		return late, nil
	}
	// Rebuild the comparison point from committed history, including stale
	// rows. Within one version generation times must never go backwards, so
	// the last row at the highest version carries the latest generation.
	highest, err := readSBOM(ctx, tx, `scope=? AND kind=? AND version>0
		ORDER BY version DESC, rowid DESC LIMIT 1`, u.Scope, u.Kind)
	if err != nil {
		return false, err
	}
	known := highest.Update
	if known.Source != "" && known.Source != u.Source {
		return false, ErrIngestConflict
	}
	if u.Version >= known.Version && u.GeneratedAt.Before(known.GeneratedAt) {
		return false, ErrIngestConflict
	}
	if u.Status == "complete" {
		prior, err := readSBOM(ctx, tx, `scope=? AND kind=? AND version=?
			AND json_extract(body_json,'$.update.status')='complete' LIMIT 1`, u.Scope, u.Kind, u.Version)
		if err != nil {
			return false, err
		}
		if prior.RunID != "" && prior.Update.Digest != u.Digest {
			return false, ErrIngestConflict
		}
	}
	return late || u.Version < known.Version, nil
}

// ImportSBOM validates before touching storage. The attempt, version history,
// positive observations and audit events commit together. Omission, partial
// reports and failed attempts never close or refresh previous findings.
func (s *Store) ImportSBOM(ctx context.Context, req adapter.SBOMRequest, raw []byte) (SBOMResult, error) {
	u, err := adapter.ParseSBOMUpdate(req, raw)
	if err != nil {
		return SBOMResult{}, fmt.Errorf("validate SBOM observation: %w", err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return SBOMResult{}, fmt.Errorf("begin SBOM observation: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	old, err := readSBOM(ctx, tx, "run_id=?", u.RunID)
	if err != nil {
		return SBOMResult{}, err
	}
	if old.RunID != "" {
		if old.Update.SBOMRequest != u.SBOMRequest || old.Update.Digest != u.Digest {
			return SBOMResult{}, ErrIngestConflict
		}
		old.Replay = true
		return old.SBOMResult, nil
	}
	stale, err := staleSBOM(ctx, tx, u)
	if err != nil {
		return SBOMResult{}, err
	}
	result := SBOMResult{RunID: u.RunID, Stale: stale}
	var items []model.SecurityFinding
	if !stale && u.Status == "complete" {
		other := "feed"
		if u.Kind == "feed" {
			other = "sbom"
		}
		peer, err := latestSBOM(ctx, tx, u.Scope, other)
		if err != nil {
			return SBOMResult{}, err
		}
		if peer.Status == "complete" {
			result.PeerRunID = peer.RunID
		}
		items, err = adapter.SBOMCandidates(u, peer)
		if err != nil {
			return SBOMResult{}, fmt.Errorf("match SBOM candidates: %w", err)
		}
		result.Observations = len(items)
	}
	if err := saveSBOM(ctx, tx, SBOMRecord{result, u}, items); err != nil {
		return SBOMResult{}, err
	}
	if err := tx.Commit(); err != nil {
		return SBOMResult{}, fmt.Errorf("commit SBOM observation: %w", err)
	}
	return result, nil
}

func saveSBOM(ctx context.Context, tx *sql.Tx, r SBOMRecord, items []model.SecurityFinding) error {
	u := r.Update
	body, err := json.Marshal(r)
	if err != nil {
		return fmt.Errorf("encode SBOM observation: %w", err)
	}
	finished := u.ObservedAt
	for _, item := range items {
		if item.Observation.ObservedAt.After(finished) {
			finished = item.Observation.ObservedAt
		}
	}
	run := model.IngestRun{ID: u.RunID, Connector: "cyclonedx", Scope: u.Scope, StartedAt: u.ObservedAt, FinishedAt: &finished,
		Coverage: model.IngestCoveragePartial, Result: model.IngestResultSuccess}
	if u.Kind == "feed" {
		run.Connector = "sbom_feed"
	}
	if u.Digest != "" {
		run.Cursor = "sha256:" + u.Digest
	}
	switch {
	case u.Status == "failed" || u.Status == "missing":
		run.Result, run.Coverage, run.Error = model.IngestResultFailed, model.IngestCoverageUnknown, u.Status
	case u.Status == "partial" || r.Stale:
		run.Result = model.IngestResultPartial
	}
	if err := insertIngestRun(ctx, tx, run); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO sbom_updates(run_id,scope,kind,version,stale,body_json) VALUES(?,?,?,?,?,?)`,
		u.RunID, u.Scope, u.Kind, u.Version, r.Stale, string(body)); err != nil {
		return fmt.Errorf("save SBOM revision: %w", err)
	}
	if u.Kind == "sbom" && u.Status == "complete" && !r.Stale && len(items) == 0 {
		asset, err := u.Target.DistributionAsset()
		if err != nil {
			return err
		}
		return projectSecurityAsset(ctx, tx, asset)
	}
	for _, item := range items {
		if err := projectSecurityFinding(ctx, tx, item); err != nil {
			return fmt.Errorf("save SBOM candidate: %w", err)
		}
	}
	return nil
}

// QuerySBOMCurrent reads both latest attempts for exactly one distribution.
func (s *Store) QuerySBOMCurrent(ctx context.Context, target adapter.SBOMTarget) (SBOMCurrent, error) {
	scope, err := target.Scope()
	if err != nil {
		return SBOMCurrent{}, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return SBOMCurrent{}, fmt.Errorf("begin current SBOM read: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	doc, err := latestSBOM(ctx, tx, scope, "sbom")
	if err != nil {
		return SBOMCurrent{}, err
	}
	feed, err := latestSBOM(ctx, tx, scope, "feed")
	if err != nil {
		return SBOMCurrent{}, err
	}
	state := SBOMCurrent{InventoryStatus: doc.Status, InventoryRunID: doc.RunID, FeedStatus: feed.Status, FeedRunID: feed.RunID}
	if doc.Status == "complete" {
		state.Components = doc.Components
		if doc.Advisories != nil {
			count := len(doc.Advisories)
			state.EmbeddedMatches = &count
		}
		if feed.Status == "complete" {
			packages := make(map[string]bool, len(doc.Components))
			for _, c := range doc.Components {
				packages[c.PURL] = true
			}
			count := 0
			for _, a := range feed.Advisories {
				if packages[a.PURL] {
					count++
				}
			}
			state.FeedMatches = &count
		}
	}
	return state, nil
}

// QuerySBOMHistory pages through selected evidence in reverse arrival order.
// The tighter limit bounds materialization of component and advisory lists.
func (s *Store) QuerySBOMHistory(ctx context.Context, target adapter.SBOMTarget, limit, offset int) ([]SBOMRecord, error) {
	scope, err := target.Scope()
	if err != nil {
		return nil, err
	}
	if limit > 10 || validateSecurityPagination(limit, offset) != nil {
		return nil, errors.New("invalid SBOM history pagination")
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return querySecurity[SBOMRecord](ctx, s.db, `SELECT body_json FROM sbom_updates WHERE scope=? ORDER BY rowid DESC LIMIT ? OFFSET ?`,
		scope, limit, offset)
}
