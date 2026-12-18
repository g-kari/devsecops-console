package store

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/findingtriage"
	"github.com/g-kari/dependabot-alert-notice/internal/model"
)

// FindingTriageEntry is private decision evidence for one revision. The
// actor is the same issuer/subject digest used by the authorization audit.
type FindingTriageEntry struct {
	Revision       uint64             `json:"revision"`
	DecisionID     string             `json:"decision_id"`
	Actor          string             `json:"actor"`
	At             time.Time          `json:"at"`
	From           model.TriageStatus `json:"from"`
	To             model.TriageStatus `json:"to"`
	Owner          string             `json:"owner"`
	Reason         string             `json:"reason"`
	EvidenceRef    string             `json:"evidence_ref,omitempty"`
	ExceptionID    string             `json:"exception_id,omitempty"`
	ExceptionStart string             `json:"exception_start,omitempty"`
	ExceptionEnd   string             `json:"exception_end,omitempty"`
}

// FindingTriagePage returns current local status and up to 20 earlier decisions.
type FindingTriagePage struct {
	Status   model.TriageStatus   `json:"status"`
	Owner    string               `json:"owner,omitempty"`
	Revision uint64               `json:"revision"`
	Entries  []FindingTriageEntry `json:"entries"`
}

// FindingTriageHistory checks the authorized scope again in the same SQLite
// snapshot. A zero cursor includes the latest revision.
func (s *Store) FindingTriageHistory(ctx context.Context, id, scope string, before uint64) (FindingTriagePage, error) {
	var none FindingTriagePage
	s.mu.RLock()
	defer s.mu.RUnlock()
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return none, fmt.Errorf("begin triage history: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	state, err := readTriageSnapshot(ctx, tx, id)
	if err != nil {
		return none, err
	}
	if state.Scope != scope {
		return none, findingtriage.ErrUnauthorized
	}
	page := FindingTriagePage{Status: state.Status, Owner: state.Owner, Revision: state.Revision, Entries: []FindingTriageEntry{}}
	rows, err := tx.QueryContext(ctx, `SELECT r.revision,e.id,e.actor,e.timestamp,r.previous_status,r.status,
			r.owner,r.reason,r.evidence_ref,r.exception_id,r.exception_start,r.exception_end
		FROM finding_triage_revisions r JOIN events e ON e.id=r.decision_id AND e.entity_id=r.finding_id
		WHERE r.finding_id=? AND 'asset:'||r.asset_id=? AND (?=0 OR r.revision<?)
		ORDER BY r.revision DESC LIMIT 20`, id, scope, before, before)
	if err != nil {
		return none, fmt.Errorf("query triage history: %w", err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var entry FindingTriageEntry
		var at string
		if err := rows.Scan(&entry.Revision, &entry.DecisionID, &entry.Actor, &at, &entry.From, &entry.To,
			&entry.Owner, &entry.Reason, &entry.EvidenceRef, &entry.ExceptionID,
			&entry.ExceptionStart, &entry.ExceptionEnd); err != nil {
			return none, fmt.Errorf("read triage entry: %w", err)
		}
		entry.At, err = time.Parse(time.RFC3339Nano, at)
		if err != nil {
			return none, fmt.Errorf("read triage entry time: %w", err)
		}
		page.Entries = append(page.Entries, entry)
	}
	if err := rows.Err(); err != nil {
		return none, fmt.Errorf("read triage history: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return none, fmt.Errorf("finish triage history: %w", err)
	}
	return page, nil
}
