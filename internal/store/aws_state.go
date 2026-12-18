package store

import (
	"context"
	"database/sql"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/adapter"
	"github.com/g-kari/dependabot-alert-notice/internal/awscollect"
	"github.com/g-kari/dependabot-alert-notice/internal/awswire"
)

//go:embed migrations/014_aws_collection.sql
var awsCollectionSchema string

// AWSCollectionStatus describes one retained target. Through is an API
// checkpoint, never a timestamp supplied by an event. Only a current,
// confirmed window has a Count, including an explicit zero.
type AWSCollectionStatus struct {
	awswire.Scope
	Source, DetectorKey                                                   string
	AttemptID, State                                                      string
	RegisteredAt, AttemptedAt, Through, LastSuccess, NextCheck, LastEvent time.Time
	Pages                                                                 int
	Count                                                                 *int
	GapFrom                                                               time.Time
}

// AWSCollectionPage bounds the retained targets shown alongside integrations.
type AWSCollectionPage struct {
	Items     []AWSCollectionStatus
	Truncated bool
}

// QueryAWSCollectionStatus evaluates retained receipts at the requested clock
// without inferring liveness or choosing a clock for the user.
func (s *Store) QueryAWSCollectionStatus(ctx context.Context, at time.Time) (AWSCollectionPage, error) {
	if !securityTime(at) {
		return AWSCollectionPage{}, ErrInvalidConnectorSnapshot
	}
	if err := s.lockSummaryRead(ctx); err != nil {
		return AWSCollectionPage{}, fmt.Errorf("wait for AWS status: %w", err)
	}
	defer s.mu.RUnlock()
	items, err := querySecurity[AWSCollectionStatus](ctx, s.db, `SELECT body_json FROM aws_collection_state ORDER BY target LIMIT 101`)
	if err != nil {
		return AWSCollectionPage{}, fmt.Errorf("read AWS status: %w", err)
	}
	page := AWSCollectionPage{Items: items[:min(100, len(items))], Truncated: len(items) > 100}
	for i := range page.Items {
		v := &page.Items[i]
		switch {
		case v.RegisteredAt.After(at) || v.AttemptedAt.After(at) || v.LastSuccess.After(at) || v.LastEvent.After(at):
			v.State = "future"
		case v.State == "success" && !at.Before(v.NextCheck):
			v.State = "overdue"
		}
		if v.State != "success" {
			v.Count = nil
			if v.State != "future" {
				v.GapFrom = v.Through
				if v.GapFrom.IsZero() {
					v.GapFrom = v.RegisteredAt
				}
			}
		}
	}
	return page, nil
}

func (s *Store) awsWrite(ctx context.Context, write func(*sql.Tx) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin AWS collection: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := write(tx); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit AWS collection: %w", err)
	}
	return nil
}

func readAWSState(ctx context.Context, tx *sql.Tx, target awscollect.Target) (AWSCollectionStatus, error) {
	var state AWSCollectionStatus
	var body string
	if err := tx.QueryRowContext(ctx, `SELECT body_json FROM aws_collection_state WHERE target=?`, target.Key()).Scan(&body); err != nil {
		return state, fmt.Errorf("read AWS checkpoint: %w", err)
	}
	if err := json.Unmarshal([]byte(body), &state); err != nil {
		return state, fmt.Errorf("decode AWS checkpoint: %w", err)
	}
	if state.Scope != target.Scope || state.Source != target.Source ||
		(target.DetectorID != "" && state.DetectorKey != target.DetectorKey(target.DetectorID)) {
		return state, ErrIngestConflict
	}
	return state, nil
}

func saveAWSState(ctx context.Context, tx *sql.Tx, target awscollect.Target, state AWSCollectionStatus, register bool) error {
	body, err := json.Marshal(state)
	if err != nil {
		return fmt.Errorf("encode AWS checkpoint: %w", err)
	}
	stmt := `INSERT INTO aws_collection_state(target,body_json) VALUES(?,?) ON CONFLICT(target) DO NOTHING`
	if !register {
		stmt = `INSERT INTO aws_collection_state(target,body_json) VALUES(?,?) ON CONFLICT(target) DO UPDATE SET body_json=excluded.body_json`
	}
	if _, err := tx.ExecContext(ctx, stmt, target.Key(), string(body)); err != nil {
		return fmt.Errorf("save AWS checkpoint: %w", err)
	}
	return nil
}

// The head, common projections, receipt and checkpoint share the caller's
// transaction. Provider time prevents an older page (or a delayed event) from
// overwriting a newer event that committed while a request was in flight.
func projectAWS(ctx context.Context, tx *sql.Tx, opts adapter.AWSOptions, versions []adapter.AWSVersion, event bool) error {
	for _, v := range versions {
		var old adapter.AWSVersion
		var body string
		err := tx.QueryRowContext(ctx, `SELECT body_json FROM aws_finding_heads WHERE source=? AND native_key=?`, v.Source, v.Key).Scan(&body)
		if err == nil {
			if err := json.Unmarshal([]byte(body), &old); err != nil {
				return fmt.Errorf("decode AWS head: %w", err)
			}
		} else if !errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("read AWS head: %w", err)
		}
		head, changed, err := v.Merge(old)
		if err != nil {
			return awscollect.ErrQuarantine
		}
		if !changed && (event || v.Evidence.ProviderUpdatedAt.Before(old.Evidence.ProviderUpdatedAt)) {
			continue
		}
		batch, err := head.Project(opts)
		if err != nil {
			return fmt.Errorf("project AWS head: %w", err)
		}
		for _, f := range batch.Findings {
			if err := projectSecurityFinding(ctx, tx, f.SecurityFinding); err != nil {
				return fmt.Errorf("save AWS finding: %w", err)
			}
		}
		encoded, err := json.Marshal(head)
		if err != nil {
			return fmt.Errorf("encode AWS head: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO aws_finding_heads(source,native_key,body_json) VALUES(?,?,?)
			ON CONFLICT(source,native_key) DO UPDATE SET body_json=excluded.body_json`, head.Source, head.Key, string(encoded)); err != nil {
			return fmt.Errorf("save AWS head: %w", err)
		}
	}
	return nil
}
