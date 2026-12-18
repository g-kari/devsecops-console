package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"

	"github.com/g-kari/dependabot-alert-notice/internal/adapter"
	"github.com/g-kari/dependabot-alert-notice/internal/linear"
	"github.com/g-kari/dependabot-alert-notice/internal/model"
)

// Load only the displayed records, in the evidence transaction. A reservation
// without a verified Linear receipt is not an existing issue.
func readActionReferences(ctx context.Context, tx *sql.Tx, items []ActionEvidence) error {
	ids := make([]string, len(items))
	var observations []string
	for i, e := range items {
		ids[i] = e.ID
		if e.Source == "dependabot" && e.Bound && e.SourceStatus == model.SourceStatusActive {
			observations = append(observations, e.ObservationID)
		}
	}
	contexts, err := readFindingContexts(ctx, tx, ids)
	if err != nil {
		return err
	}
	for i := range items {
		items[i].Contexts = contexts[items[i].ID]
	}
	encoded, err := json.Marshal(ids)
	if err != nil {
		return fmt.Errorf("encode action finding IDs: %w", err)
	}
	rows, err := tx.QueryContext(ctx, `SELECT p.key,l.team_id,l.team_key,l.issue_id,l.identifier,l.issue_url,l.state_name
		FROM json_each(?) p JOIN linear_links l ON l.finding_id=p.value ORDER BY p.key,l.team_key,l.team_id`, string(encoded))
	if err != nil {
		return fmt.Errorf("query action issues: %w", err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var pos int
		var issue linear.Issue
		if err := rows.Scan(&pos, &issue.Team.ID, &issue.Team.Key, &issue.ID, &issue.Identifier, &issue.URL, &issue.State.Name); err != nil {
			return fmt.Errorf("scan action issue: %w", err)
		}
		if issue.Matches(issue.Team.ID, issue.ID) {
			items[pos].IssueIDs = append(items[pos].IssueIDs, issue.Identifier)
		}
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("read action issues: %w", err)
	}
	if len(observations) == 0 {
		return nil
	}
	return readActionPRs(ctx, tx, items, observations)
}

// The native ID narrows the lookup, but only a unique, matching source
// snapshot can attest to a PR number. Never infer it from a URL or title.
func readActionPRs(ctx context.Context, tx *sql.Tx, items []ActionEvidence, observations []string) error {
	encoded, err := json.Marshal(observations)
	if err != nil {
		return fmt.Errorf("encode action observation IDs: %w", err)
	}
	// Let SQLite index the small selection instead of rescanning all legacy
	// alerts for every displayed observation.
	rows, err := tx.QueryContext(ctx, `WITH page AS MATERIALIZED (
		SELECT id,fingerprint,source_finding_id FROM observations
		WHERE id IN (SELECT value FROM json_each(?))
	)
	SELECT o.id,o.fingerprint,a.alert_json,count(*) OVER (PARTITION BY o.id)
	FROM alert_records a JOIN page o ON a.resolved_at IS NULL
	AND lower(a.owner || '/' || a.repo || ':' || a.number) = o.source_finding_id`, string(encoded))
	if err != nil {
		return fmt.Errorf("query action PRs: %w", err)
	}
	defer func() { _ = rows.Close() }()
	page := make(map[string]*ActionEvidence, len(observations))
	for i := range items {
		page[items[i].ObservationID] = &items[i]
	}
	for rows.Next() {
		var id, fingerprint, body string
		var matches int
		if err := rows.Scan(&id, &fingerprint, &body, &matches); err != nil {
			return fmt.Errorf("scan action PR: %w", err)
		}
		var record model.AlertRecord
		if matches != 1 || json.Unmarshal([]byte(body), &record.Alert) != nil || record.Alert.PRNumber <= 0 {
			continue
		}
		e := page[id]
		current, err := adapter.NormalizeDependabot(record, e.RunID, e.ObservedAt)
		if err != nil || current.Finding.ID != e.ID || current.Asset.ID != e.AssetID || current.Asset.NativeID != e.AssetNativeID ||
			current.Finding.PackageName != e.PackageName || current.Finding.PackageEcosystem != e.PackageEcosystem ||
			current.Finding.FixedVersion != e.FixedVersion || current.Finding.SourceStatus != e.SourceStatus ||
			current.Finding.VulnerabilityID != e.VulnerabilityID || current.Observation.SourceFindingID != e.SourceFindingID ||
			current.Observation.Fingerprint != fingerprint || current.Observation.ID != id {
			continue
		}
		e.PRNumber = record.Alert.PRNumber
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("read action PRs: %w", err)
	}
	return nil
}
