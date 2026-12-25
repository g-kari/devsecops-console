package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/model"
)

// RelatedFindingPage describes a read-only same-CVE association, not duplicate
// identity or exploitability. None indicates an anchor without a canonical CVE.
type RelatedFindingPage struct {
	FindingPage
	AnchorID     string `json:"anchor_id"`
	CVEID        string `json:"cve_id,omitempty"`
	Relationship string `json:"relationship"`
}

// QueryRelatedFindings returns distinct findings with the anchor's exact CVE.
// Anchor selection, count, provenance and enrichment share one read snapshot.
func (s *Store) QueryRelatedFindings(ctx context.Context, id string, query FindingQuery) (RelatedFindingPage, error) {
	return s.queryRelatedFindings(ctx, id, query, nil)
}

// FindingWorkDetail binds the selected finding to one bounded page of related
// evidence. These additional fields are never part of the related JSON API.
type FindingWorkDetail struct {
	Detail      FindingDetail
	Related     RelatedFindingPage
	Evidence    map[string]ActionEvidence
	Comparisons map[string]model.FindingComparison
}

// GetFindingWorkDetail reads the anchor, related page and their collection
// records in one snapshot, without applying the return queue's filters.
func (s *Store) GetFindingWorkDetail(ctx context.Context, id string, limit, offset int, at time.Time) (FindingWorkDetail, error) {
	var work FindingWorkDetail
	readDetail := func(tx *sql.Tx, page RelatedFindingPage) error {
		detail, err := readFindingDetail(ctx, tx, id)
		if err != nil {
			return err
		}
		work.Detail = detail
		if page.CVEID == "" {
			return nil
		}
		return work.readEvidence(ctx, tx, page, at)
	}
	page, err := s.queryRelatedFindings(ctx, id, FindingQuery{Limit: limit, Offset: offset}, readDetail)
	if err != nil {
		return FindingWorkDetail{}, fmt.Errorf("read finding work detail: %w", err)
	}
	work.Related = page
	return work, nil
}

func (work *FindingWorkDetail) readEvidence(ctx context.Context, tx *sql.Tx, page RelatedFindingPage, at time.Time) error {
	// Only fetch the explicit anchor plus the IDs on this monitored page.
	// The anchor may be a bookmark into retained, out-of-scope history.
	ids := []string{page.AnchorID}
	for _, item := range page.Items {
		ids = append(ids, item.ID)
	}
	encoded, err := json.Marshal(ids)
	if err != nil {
		return fmt.Errorf("encode evidence selection: %w", err)
	}
	rows, err := actionEvidenceRows(ctx, tx, ` FROM json_each(?) selected
		JOIN findings f ON f.id=selected.value JOIN assets a ON a.id=f.asset_id
		ORDER BY selected.key`, "", string(encoded))
	if err != nil {
		return fmt.Errorf("read selected findings: %w", err)
	}
	defer func() { _ = rows.Close() }()
	work.Evidence = make(map[string]ActionEvidence, len(ids))
	work.Comparisons = make(map[string]model.FindingComparison, len(page.Items))
	var anchor model.ComparisonEvidence
	for rows.Next() {
		record, err := scanActionEvidence(rows)
		if err != nil {
			return fmt.Errorf("read selected observation: %w", err)
		}
		if record.ID != ids[len(work.Evidence)] || record.VulnerabilityID != page.CVEID {
			return fmt.Errorf("inconsistent selected finding")
		}
		work.Evidence[record.ID] = record.ActionEvidence
		if record.ID == page.AnchorID {
			anchor = record.comparisonEvidence()
		} else {
			work.Comparisons[record.ID] = model.CompareFindingEvidence(anchor, record.comparisonEvidence(), at, actionObservationWindow)
		}
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("iterate selected observations: %w", err)
	}
	if len(work.Evidence) != len(ids) {
		return fmt.Errorf("missing selected finding")
	}
	return nil
}

func (r actionRecord) comparisonEvidence() model.ComparisonEvidence {
	var evidence model.ComparisonEvidence
	evidence.Asset, evidence.Finding = r.asset, r.Finding
	evidence.Observation = model.Observation{
		ID: r.ObservationID, Source: r.Source, SourceFindingID: r.SourceFindingID,
		FindingID: r.ID, IngestRunID: r.RunID, ObservedAt: r.ObservedAt,
	}
	if r.Bound {
		evidence.Observation.Fingerprint = r.fingerprint
	}
	evidence.Run = model.IngestRun{
		ID: r.RunID, Connector: r.connector, Scope: r.Scope, Result: r.Result,
		Coverage: r.Coverage, StartedAt: r.StartedAt,
	}
	if !r.FinishedAt.IsZero() {
		evidence.Run.FinishedAt = &r.FinishedAt
	}
	// Neither the adapter's correlation tuple nor a repository, timestamp
	// or manual version proves a shared revision. Only an explicitly
	// identified container image has an immutable target in these records.
	evidence.SnapshotID = r.ImageDigest
	return evidence
}

func (s *Store) queryRelatedFindings(ctx context.Context, id string, query FindingQuery, readDetail func(*sql.Tx, RelatedFindingPage) error) (RelatedFindingPage, error) {
	if query.CVEID != "" {
		return RelatedFindingPage{}, fmt.Errorf("related finding query cannot override anchor CVE")
	}
	if err := validateFindingQuery(query); err != nil {
		return RelatedFindingPage{}, fmt.Errorf("validate related finding query: %w", err)
	}
	if id == "" || !validSecurityQueryText(id, 128) {
		return RelatedFindingPage{}, fmt.Errorf("get related anchor: %w", ErrFindingNotFound)
	}
	if err := s.lockSummaryRead(ctx); err != nil {
		return RelatedFindingPage{}, fmt.Errorf("wait for related findings: %w", err)
	}
	defer s.mu.RUnlock()
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return RelatedFindingPage{}, fmt.Errorf("begin related finding page: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	var body, category string
	if err := tx.QueryRowContext(ctx, "SELECT body_json,category FROM findings WHERE id=?", id).Scan(&body, &category); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return RelatedFindingPage{}, fmt.Errorf("get related anchor: %w", ErrFindingNotFound)
		}
		return RelatedFindingPage{}, fmt.Errorf("read related anchor: %w", err)
	}
	var anchor model.Finding
	if err := json.Unmarshal([]byte(body), &anchor); err != nil {
		return RelatedFindingPage{}, fmt.Errorf("decode related anchor: %w", err)
	}
	page := RelatedFindingPage{FindingPage: FindingPage{Items: make([]FindingView, 0), Limit: query.Limit, Offset: query.Offset}, AnchorID: id, Relationship: "none"}
	if category == "vulnerability" && anchor.Category == "vulnerability" && canonicalFindingCVE(anchor.VulnerabilityID) {
		page.CVEID = anchor.VulnerabilityID
		page.Relationship = "same_cve"
		query.CVEID = page.CVEID
		page.FindingPage, err = readFindingPage(ctx, tx, query, id)
		if err != nil {
			return RelatedFindingPage{}, fmt.Errorf("read related finding page: %w", err)
		}
	}
	if readDetail != nil {
		if err := readDetail(tx, page); err != nil {
			return RelatedFindingPage{}, fmt.Errorf("read related evidence: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return RelatedFindingPage{}, fmt.Errorf("finish related finding page: %w", err)
	}
	return page, nil
}
