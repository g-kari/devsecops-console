package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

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

// latestSBOMAttempt retains the observation clock even when the payload of
// this attempt has since been superseded by a late report.
func latestSBOMAttempt(ctx context.Context, tx *sql.Tx, scope, kind string) (adapter.SBOMUpdate, error) {
	r, err := readSBOM(ctx, tx, "scope=? AND kind=? AND stale=0 ORDER BY rowid DESC LIMIT 1", scope, kind)
	if err != nil {
		return adapter.SBOMUpdate{}, err
	}
	if r.RunID == "" {
		r.Update.Status = "unknown"
	}
	return r.Update, nil
}

// latestSBOM is the shared view for queries and matching. Neither an obsolete
// attempt nor a late replacement is evidence of a current inventory or feed.
func latestSBOM(ctx context.Context, tx *sql.Tx, scope, kind string) (adapter.SBOMUpdate, error) {
	current, err := latestSBOMAttempt(ctx, tx, scope, kind)
	if err != nil {
		return current, err
	}
	if current.Version != 0 {
		stale, err := staleSBOMRevision(ctx, tx, current)
		if stale || errors.Is(err, ErrIngestConflict) {
			return adapter.SBOMUpdate{SBOMRequest: adapter.SBOMRequest{Status: "unknown"}}, nil
		}
		if err != nil {
			return current, err
		}
	}
	// Legacy complete rows must not claim known membership or qualify as
	// matching peers unless the required list is present. Explicit empty
	// lists remain complete, and the original attempt stays in history.
	if current.Status == "complete" && ((kind == "sbom" && current.Components == nil) ||
		(kind == "feed" && current.Advisories == nil)) {
		return adapter.SBOMUpdate{SBOMRequest: adapter.SBOMRequest{Status: "unknown"}}, nil
	}
	return current, nil
}

// Rebuild the bounds from revision metadata, including late and partial
// reports. Older importers could accept a source change or a generation
// rollback, so the last row at the highest version is insufficient.
func staleSBOMRevision(ctx context.Context, tx *sql.Tx, u adapter.SBOMUpdate) (bool, error) {
	rows, err := tx.QueryContext(ctx, `SELECT version, json_extract(body_json,'$.update.source'),
		json_extract(body_json,'$.update.generated_at'), json_extract(body_json,'$.update.status'),
		json_extract(body_json,'$.update.digest') FROM sbom_updates
		WHERE scope=? AND kind=? AND version>0 ORDER BY rowid`, u.Scope, u.Kind)
	if err != nil {
		return false, fmt.Errorf("query SBOM revisions: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var highest int64
	var generated time.Time
	for rows.Next() {
		var version int64
		var source, timestamp, status, digest string
		if err := rows.Scan(&version, &source, &timestamp, &status, &digest); err != nil {
			return false, fmt.Errorf("read SBOM revision metadata: %w", err)
		}
		// The first versioned report pins the source. A mixed legacy
		// revision can only be superseded by a new version of that source.
		if (highest == 0 || version == u.Version) && source != u.Source {
			return false, ErrIngestConflict
		}
		if version == u.Version && status == "complete" && u.Status == "complete" && digest != u.Digest {
			return false, ErrIngestConflict
		}
		if version < highest {
			continue // A late lower version cannot advance the generation clock.
		}
		at, err := time.Parse(time.RFC3339Nano, timestamp)
		if err != nil {
			return false, fmt.Errorf("parse SBOM generation time: %w", err)
		}
		highest = version
		if at.After(generated) {
			generated = at
		}
	}
	if err := rows.Err(); err != nil {
		return false, fmt.Errorf("iterate SBOM revision metadata: %w", err)
	}
	if u.Version >= highest && u.GeneratedAt.Before(generated) {
		return false, ErrIngestConflict
	}
	return u.Version < highest, nil
}

func staleSBOM(ctx context.Context, tx *sql.Tx, u adapter.SBOMUpdate) (bool, error) {
	current, err := latestSBOMAttempt(ctx, tx, u.Scope, u.Kind)
	if err != nil {
		return false, err
	}
	late := u.ObservedAt.Before(current.ObservedAt)
	if u.Version == 0 {
		return late, nil
	}
	stale, err := staleSBOMRevision(ctx, tx, u)
	return late || stale, err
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
