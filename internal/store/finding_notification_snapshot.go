package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"fmt"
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
			raw, err := json.Marshal(g)
			if err != nil {
				return nil, fmt.Errorf("hash notification target: %w", err)
			}
			key := fmt.Sprintf("%x", sha256.Sum256(raw))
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

// Current positive observations may survive a later failed or empty run.
// A resolution, however, needs a matching explicit status on the latest
// successful, fully covered receipt. Neither an absence nor a local closure
// contributes one. Restrict rows to the asset kind in the trusted inventory.
const notificationFindingsSQL = `
SELECT j.value,f.id,f.severity,f.source_status,f.triage_status,coalesce(d.revision,0),
       r.finished_at,o.observed_at,
       r.id=j.key AND json_extract(o.body_json,'$.observed_source_status') IS 'resolved'
FROM json_each(?) j
JOIN connector_target_evidence last ON last.run_id=j.key
JOIN connector_targets t ON t.id=last.target_id
JOIN connector_target_evidence e ON e.target_id=t.id AND e.permission_denied=0
JOIN ingest_runs r ON r.id=e.run_id AND r.connector=t.source AND r.scope=t.scope
JOIN observations o ON o.ingest_run_id=r.id AND o.source=t.source
JOIN findings f ON f.id=o.finding_id AND f.last_seen=o.observed_at AND f.fingerprint=o.fingerprint
JOIN assets a ON a.id=f.asset_id AND a.type=t.kind
LEFT JOIN finding_triage_revisions d ON d.finding_id=f.id AND d.revision=(
  SELECT max(revision) FROM finding_triage_revisions WHERE finding_id=f.id)
WHERE r.result IN ('success','partial') AND
 ((t.kind='repository' AND a.provider='github' AND a.native_id=t.scope COLLATE NOCASE)
  OR (t.source='trivy' AND a.provider='trivy' AND a.account=t.scope))
LIMIT ?`

func readNotificationFindings(ctx context.Context, tx *sql.Tx, at time.Time, cfg *config.Config, latest map[string]string, snapshot NotificationSnapshot) error {
	bindings, err := json.Marshal(latest)
	if err != nil {
		return fmt.Errorf("encode notification bindings: %w", err)
	}
	const maxRows = 50000
	rows, err := tx.QueryContext(ctx, notificationFindingsSQL, string(bindings), maxRows+1)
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
		var confirmed bool
		if err := rows.Scan(&key, &id, &f.Severity, &f.Status, &f.Triage, &f.Revision, &finished, &observed, &confirmed); err != nil {
			return fmt.Errorf("scan notification finding: %w", err)
		}
		end, err1 := connectorStatusTime(finished)
		seen, err2 := connectorStatusTime(observed)
		if err1 != nil || err2 != nil || !securityUUID(id) {
			return ErrInvalidConnectorSnapshot
		}
		if end.After(at) || seen.After(at) || !cfg.ShouldNotify(string(f.Severity)) {
			continue
		}
		switch f.Severity {
		case model.SeverityCritical, model.SeverityHigh, model.SeverityMedium, model.SeverityLow:
		default:
			f.Severity = "unknown"
		}
		scope := snapshot[key]
		token := fmt.Sprintf("%x", sha256.Sum256([]byte(id)))
		if f.Status == model.SourceStatusResolved && (!confirmed || scope.Coverage != "success") {
			if scope.Findings[token].Status == model.SourceStatusResolved {
				continue
			}
			f.Status = model.SourceStatusUnknown
		}
		scope.Findings[token] = f
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("iterate notification findings: %w", err)
	}
	return nil
}
