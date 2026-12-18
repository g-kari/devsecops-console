package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"strings"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/config"
	"github.com/g-kari/dependabot-alert-notice/internal/model"
	"github.com/g-kari/dependabot-alert-notice/internal/policy"
)

// NotificationTarget is an explicit grant for one version of one collector
// binding. Owner-wide grants cannot authorize a repository digest.
type NotificationTarget struct {
	Source   string
	Revision int64
	Target   ConnectorTarget
}

// NotificationFinding contains only the disposition and severity used in a diff.
type NotificationFinding struct {
	Status        model.SourceStatus
	LastConfirmed model.SourceStatus
	Severity      model.Severity
	Triage        model.TriageStatus
	Revision      int64
}

// NotificationScope is the latest attributed coverage and observed findings.
// The map keys are one-way identities, never external IDs or evidence.
type NotificationScope struct {
	Source, Coverage string
	Findings         map[string]NotificationFinding
	Filtered         bool `json:"-"`
}

// NotificationSnapshot is keyed by a digest of the entire target grant.
type NotificationSnapshot map[string]NotificationScope

// FindingNotificationSnapshot reads attribution, observations and local
// decisions in one transaction. No saved settings or scope-only fallback can
// confer access. A missing target does not provide resolution evidence.
func (s *Store) FindingNotificationSnapshot(ctx context.Context, at time.Time, cfg *config.Config, grants []NotificationTarget) (NotificationSnapshot, error) {
	if !securityTime(at.UTC()) || len(grants) > 1000 || cfg == nil {
		return nil, ErrInvalidConnectorSnapshot
	}
	allowed := make(map[NotificationTarget]bool)
	sources := make(map[string]bool)
	monitored := policy.MonitoringMatcher(cfg.Targets)
	for _, g := range grants {
		if !validConnectorTarget(g.Source, g.Target) || g.Target.Kind == "owner" || g.Revision < 0 {
			return nil, ErrInvalidConnectorSnapshot
		}
		if g.Target.Kind == "repository" {
			owner, repo, _ := strings.Cut(g.Target.Scope, "/")
			if !monitored(owner, repo) {
				continue
			}
		}
		allowed[g], sources[g.Source] = true, true
	}
	if err := s.lockSummaryRead(ctx); err != nil {
		return nil, fmt.Errorf("wait for notification snapshot: %w", err)
	}
	defer s.mu.RUnlock()
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, fmt.Errorf("begin notification snapshot: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	snapshot := NotificationSnapshot{}
	// A latest receipt uniquely identifies its attributed target. Never
	// project current findings from a different subject with the same scope.
	latest := map[string]string{}
	for source := range sources {
		p, err := readConnectorCoverage(ctx, tx, ConnectorStatusQuery{Source: source, AsOf: at, Limit: 1000})
		if err != nil {
			return nil, fmt.Errorf("read notification coverage: %w", err)
		}
		if p.Basis != "inventory" || p.Revision == nil {
			continue
		}
		for _, item := range p.Items {
			g := NotificationTarget{source, int64(*p.Revision), item.ConnectorTarget}
			if !allowed[g] {
				continue
			}
			key, err := notificationTargetKey(g)
			if err != nil {
				return nil, err
			}
			snapshot[key] = NotificationScope{Source: source, Coverage: item.Status, Findings: map[string]NotificationFinding{}}
			if item.LatestAttempt != nil && !item.LatestAttempt.Future && item.Status != "permission_denied" {
				latest[item.LatestAttempt.ID] = key
			}
		}
	}
	if len(latest) > 0 {
		if err := readNotificationFindings(ctx, tx, at, cfg, latest, snapshot); err != nil {
			return nil, err
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("finish notification snapshot: %w", err)
	}
	return snapshot, nil
}

func notificationTargetKey(g NotificationTarget) (string, error) {
	raw, err := json.Marshal(g)
	if err != nil {
		return "", fmt.Errorf("hash notification target: %w", err)
	}
	return fmt.Sprintf("%x", sha256.Sum256(raw)), nil
}

// LegacyFindingCoverage reconstructs only the raw success/zero distinction
// for an old batch hash. The live coverage query intentionally marks a later
// receipt as future, so it cannot recover this distinction after a restart.
// This projection must never supply findings or coverage to a new message.
func (s *Store) LegacyFindingCoverage(ctx context.Context, at time.Time, grants []NotificationTarget, before NotificationSnapshot) (NotificationSnapshot, error) {
	candidate := maps.Clone(before)
	for _, g := range grants {
		key, err := notificationTargetKey(g)
		if err != nil {
			return nil, err
		}
		scope := candidate[key]
		if scope.Coverage != "success" && scope.Coverage != "success_zero" {
			continue
		}
		var count *int
		err = s.db.QueryRowContext(ctx, `SELECT e.result_count FROM connector_targets t
 JOIN connector_target_evidence e ON e.target_id=t.id
 JOIN ingest_runs r ON r.id=e.run_id AND r.connector=t.source AND r.scope=t.scope
 WHERE t.source=? AND t.revision=? AND t.kind=? AND t.subject=? AND t.scope=?
 AND rtrim(r.finished_at,'Z')<=? ORDER BY `+securityTimeDescending("r.started_at")+`,r.id DESC LIMIT 1`,
			g.Source, g.Revision, g.Target.Kind, g.Target.Subject, g.Target.Scope, strings.TrimSuffix(at.UTC().Format(time.RFC3339Nano), "Z")).Scan(&count)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return nil, fmt.Errorf("recover legacy finding coverage: %w", err)
		}
		if count != nil {
			scope.Coverage = "success"
			if *count == 0 {
				scope.Coverage = "success_zero"
			}
			candidate[key] = scope
		}
	}
	return candidate, nil
}

// Rank observations within each attributed target, excluding failed runs
// before ranking and applying the severity filter afterwards. Canonical UTC
// timestamps sort at nanosecond precision once the trailing Z is removed.
// Only triage is shared across collectors. Missing legacy facts stay unknown.
var notificationFindingsSQL = `
WITH ranked AS (
 SELECT j.value AS scope_key, o.id AS observation_id, r.id=j.key AS latest,
        r.finished_at, row_number() OVER (
          PARTITION BY t.id,o.finding_id ORDER BY ` + securityTimeDescending("o.observed_at") + "," +
	securityTimeDescending("r.started_at") + `,r.id DESC,o.id DESC) AS position
 FROM json_each(?1) j
 JOIN connector_target_evidence last ON last.run_id=j.key
 JOIN connector_targets t ON t.id=last.target_id
 JOIN connector_target_evidence e ON e.target_id=t.id AND e.permission_denied=0
 JOIN ingest_runs r ON r.id=e.run_id AND r.connector=t.source AND r.scope=t.scope
 JOIN observations o ON o.ingest_run_id=r.id AND o.source=t.source
 JOIN findings f ON f.id=o.finding_id
 JOIN assets a ON a.id=f.asset_id AND a.type=t.kind
 WHERE r.result IN ('success','partial')
   AND rtrim(r.finished_at,'Z')<=?2 AND rtrim(o.observed_at,'Z')<=?2
   AND ((t.kind='repository' AND a.provider='github' AND a.native_id=t.scope COLLATE NOCASE)
     OR (t.source='trivy' AND a.provider='trivy' AND a.account=t.scope))
)
SELECT ranked.scope_key,f.id,coalesce(json_extract(o.body_json,'$.observed_severity'),'unknown'),
       coalesce(json_extract(o.body_json,'$.observed_source_status'),'unknown'),
       f.triage_status,coalesce(d.revision,0),ranked.finished_at,o.observed_at,ranked.latest
FROM ranked JOIN observations o ON o.id=ranked.observation_id
JOIN findings f ON f.id=o.finding_id
LEFT JOIN finding_triage_revisions d ON d.finding_id=f.id AND d.revision=(
  SELECT max(revision) FROM finding_triage_revisions WHERE finding_id=f.id)
WHERE ranked.position=1 LIMIT ?3`

func readNotificationFindings(ctx context.Context, tx *sql.Tx, at time.Time, cfg *config.Config, latest map[string]string, snapshot NotificationSnapshot) error {
	bindings, err := json.Marshal(latest)
	if err != nil {
		return fmt.Errorf("encode notification bindings: %w", err)
	}
	const maxRows = 50000
	cutoff := strings.TrimSuffix(at.UTC().Format(time.RFC3339Nano), "Z")
	rows, err := tx.QueryContext(ctx, notificationFindingsSQL, string(bindings), cutoff, maxRows+1)
	if err != nil {
		return fmt.Errorf("query notification findings: %w", err)
	}
	defer func() { _ = rows.Close() }()
	for i := 0; rows.Next(); i++ {
		if i == maxRows {
			return fmt.Errorf("notification observation limit exceeded")
		}
		var key, id, finished, observed string
		var f NotificationFinding
		var latestAttempt bool
		if err := rows.Scan(&key, &id, &f.Severity, &f.Status, &f.Triage, &f.Revision, &finished, &observed, &latestAttempt); err != nil {
			return fmt.Errorf("scan notification finding: %w", err)
		}
		end, err1 := connectorStatusTime(finished)
		seen, err2 := connectorStatusTime(observed)
		if err1 != nil || err2 != nil || !securityUUID(id) || !knownTrendSourceStatus(f.Status) {
			return ErrInvalidConnectorSnapshot
		}
		if end.After(at) || seen.After(at) {
			continue
		}
		scope := snapshot[key]
		if !cfg.ShouldNotify(string(f.Severity)) {
			scope.Filtered = true
			snapshot[key] = scope
			continue
		}
		switch f.Severity {
		case model.SeverityCritical, model.SeverityHigh, model.SeverityMedium, model.SeverityLow:
		default:
			f.Severity = "unknown"
		}
		token := fmt.Sprintf("%x", sha256.Sum256([]byte(id)))
		// A retained observation alone cannot certify a resolution.
		if f.Status == model.SourceStatusResolved && (!latestAttempt || scope.Coverage != "success") {
			f.Status = model.SourceStatusUnknown
		}
		scope.Findings[token] = f
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("iterate notification findings: %w", err)
	}
	return nil
}
