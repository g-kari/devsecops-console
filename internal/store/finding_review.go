package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/g-kari/dependabot-alert-notice/internal/adapter"
	"github.com/g-kari/dependabot-alert-notice/internal/model"
)

// FindingReview reads the legacy alert for an active, monitored Dependabot
// observation. Never attach an evaluation by advisory or package name alone.
func (s *Store) FindingReview(ctx context.Context, detail FindingDetail) (*model.AlertRecord, error) {
	f := detail.Finding
	if f.Source != "dependabot" || f.SourceStatus != model.SourceStatusActive || detail.OutsideMonitoring(ctx) || len(detail.Observations) == 0 {
		return nil, nil
	}
	latest := detail.Observations[len(detail.Observations)-1]
	if f.AssetID != detail.Asset.ID || latest.FindingID != f.ID ||
		latest.Source != f.Source || latest.SourceFindingID != f.SourceFindingID {
		return nil, nil
	}
	owner, repo, ok := strings.Cut(detail.Asset.NativeID, "/")
	n, err := strconv.Atoi(strings.TrimPrefix(f.SourceFindingID, detail.Asset.NativeID+":"))
	if !ok || err != nil || n < 1 {
		return nil, nil
	}
	if err := s.lockSummaryRead(ctx); err != nil {
		return nil, fmt.Errorf("wait for alert review: %w", err)
	}
	defer s.mu.RUnlock()
	var a model.AlertRecord
	var id, matches int
	var alert, evaluation []byte
	// Legacy names retain casing. Reject ambiguous case variants rather
	// than picking an arbitrary episode when reading a normalized identity.
	err = s.db.QueryRowContext(ctx, `SELECT id,alert_json,eval_status,eval_json,count(*) OVER ()
		FROM alert_records WHERE owner=? COLLATE NOCASE AND repo=? COLLATE NOCASE
		AND number=? AND resolved_at IS NULL LIMIT 1`, owner, repo, n).
		Scan(&id, &alert, &a.EvalStatus, &evaluation, &matches)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read alert review: %w", err)
	}
	if matches != 1 {
		return nil, nil
	}
	if err := json.Unmarshal(alert, &a.Alert); err != nil {
		return nil, fmt.Errorf("decode review alert: %w", err)
	}
	current, err := adapter.NormalizeDependabot(a, latest.IngestRunID, latest.ObservedAt)
	if err != nil {
		return nil, fmt.Errorf("verify review alert: %w", err)
	}
	if current.Finding.ID != f.ID || current.Asset.ID != detail.Asset.ID || current.Finding.VulnerabilityID != f.VulnerabilityID ||
		current.Observation.SourceFindingID != f.SourceFindingID || current.Observation.Fingerprint != latest.Fingerprint {
		return nil, nil
	}
	a.Alert.ID = id
	if a.EvalStatus == model.EvalStatusDone && len(evaluation) > 0 {
		if err := json.Unmarshal(evaluation, &a.Evaluation); err != nil {
			return nil, fmt.Errorf("decode saved review: %w", err)
		}
	}
	return &a, nil
}
