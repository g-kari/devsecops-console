package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/adapter"
	"github.com/g-kari/dependabot-alert-notice/internal/awscollect"
	"github.com/g-kari/dependabot-alert-notice/internal/model"
)

// AWSCollectionConfig is an injection boundary for offline exercises. The
// application does not construct a reader or start an AWS poller on its own.
type AWSCollectionConfig struct {
	Enabled bool
	Targets []awscollect.Target
	Reader  awscollect.Reader
	Now     func() time.Time
}

// AWSCollector accepts only the targets fixed at construction.
type AWSCollector struct {
	store   *Store
	reader  awscollect.Reader
	targets []awscollect.Target
	now     func() time.Time
}

// NewAWSCollector registers explicit targets for coverage even before the
// first request. Disabled configurations do no work and retain no reader.
func (s *Store) NewAWSCollector(ctx context.Context, cfg AWSCollectionConfig) (*AWSCollector, error) {
	if !cfg.Enabled {
		return &AWSCollector{}, nil
	}
	if cfg.Reader == nil || len(cfg.Targets) == 0 || len(cfg.Targets) > 100 {
		return nil, errors.New("AWS collection requires a reader and 1-100 explicit targets")
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	at := cfg.Now().UTC()
	seen := map[awscollect.Target]bool{}
	for _, t := range cfg.Targets {
		if !t.Valid() || seen[t] || !securityTime(at) {
			return nil, errors.New("invalid AWS collection configuration")
		}
		seen[t] = true
	}
	if err := s.awsWrite(ctx, func(tx *sql.Tx) error {
		for _, t := range cfg.Targets {
			state := AWSCollectionStatus{Scope: t.Scope, Source: t.Source, State: "waiting", RegisteredAt: at, NextCheck: at}
			if t.DetectorID != "" {
				state.DetectorKey = t.DetectorKey(t.DetectorID)
			}
			if err := saveAWSState(ctx, tx, t, state, true); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		return nil, err
	}
	return &AWSCollector{store: s, reader: cfg.Reader, targets: append([]awscollect.Target(nil), cfg.Targets...), now: cfg.Now}, nil
}

// Run wakes for the earliest target deadline. The in-memory schedule avoids
// revisiting every checkpoint on each wake. A restart or a due target always
// checks the persisted NextCheck before contacting the reader.
func (c *AWSCollector) Run(ctx context.Context) error {
	if len(c.targets) == 0 {
		return nil
	}
	next := make([]time.Time, len(c.targets))
	for {
		for i, target := range c.targets {
			if err := ctx.Err(); err != nil {
				return err
			}
			if c.now().Before(next[i]) {
				continue
			}
			deadline, err := c.reconcile(ctx, target, true)
			if err != nil && ctx.Err() == nil {
				slog.WarnContext(ctx, "AWS reconciliation incomplete", "error", err)
			}
			if deadline.IsZero() {
				// No checkpoint was available (for example a DB error).
				// Do not spin on an already elapsed deadline.
				deadline = c.now().Add(awscollect.Interval)
			}
			next[i] = deadline
		}
		wake := slices.MinFunc(next, time.Time.Compare)
		timer := time.NewTimer(wake.Sub(c.now()))
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}

// Reconcile requests a manual snapshot, including recovery of interrupted
// attempts. Even manual requests must honor a persisted rate limit.
func (c *AWSCollector) Reconcile(ctx context.Context) error {
	var failures []error
	for _, t := range c.targets {
		if err := ctx.Err(); err != nil {
			return err
		}
		if _, err := c.reconcile(ctx, t, false); err != nil {
			failures = append(failures, err)
		}
	}
	return errors.Join(failures...)
}

func (c *AWSCollector) reconcile(ctx context.Context, t awscollect.Target, scheduled bool) (time.Time, error) {
	id, err := securityID()
	if err != nil {
		return time.Time{}, err
	}
	var request awscollect.Request
	var next time.Time
	err = c.store.awsWrite(ctx, func(tx *sql.Tx) error {
		s, err := readAWSState(ctx, tx, t)
		if err != nil {
			return err
		}
		at := c.now().UTC()
		if at.Before(s.AttemptedAt) || at.Before(s.RegisteredAt) || at.Before(s.LastSuccess) {
			return ErrIngestConflict
		}
		if (scheduled || s.State == "rate_limited") && at.Before(s.NextCheck) {
			next = s.NextCheck
			return nil
		}
		if s.Through.Equal(at) {
			return nil
		}
		request = awscollect.Request{Target: t, From: s.Through, Through: at}
		next = at.Add(awscollect.Interval)
		s.AttemptID, s.AttemptedAt, s.NextCheck = id, at, next
		s.State, s.Pages, s.Count = "running", 0, nil
		return saveAWSState(ctx, tx, t, s, false)
	})
	if err != nil || request.Through.IsZero() {
		return next, err
	}
	// Never hold the SQLite transaction or store mutex during a reader call.
	readCtx, cancel := context.WithTimeout(ctx, time.Minute)
	batch, pages, readErr := awscollect.Fetch(readCtx, c.reader, request, id)
	cancel()
	err = c.finish(ctx, t, id, pages, batch, readErr)
	if errors.Is(err, awscollect.ErrQuarantine) {
		// A conflict with prior evidence rolled back the entire projection.
		readErr = err
		err = c.finish(ctx, t, id, pages, adapter.AWSBatch{}, readErr)
	}
	return next, errors.Join(err, readErr)
}

func (c *AWSCollector) finish(ctx context.Context, t awscollect.Target, id string, pages int, batch adapter.AWSBatch, readErr error) error {
	return c.store.awsWrite(ctx, func(tx *sql.Tx) error {
		s, err := readAWSState(ctx, tx, t)
		if err != nil {
			return err
		}
		done := c.now().UTC()
		if s.AttemptID != id || s.State != "running" || done.Before(s.AttemptedAt) || done.Before(s.LastEvent) {
			return ErrIngestConflict
		}
		s.Pages = pages
		run := model.IngestRun{ID: id, Connector: t.Source, Scope: t.Key(), StartedAt: s.AttemptedAt, FinishedAt: &done}
		versions := batch.Versions()
		if readErr != nil {
			run.Result, run.Coverage = model.IngestResultFailed, model.IngestCoverageUnknown
			if pages > 0 || errors.Is(readErr, awscollect.ErrIncomplete) {
				run.Result, run.Coverage = model.IngestResultPartial, model.IngestCoveragePartial
			}
			s.State = run.Result
			switch {
			case errors.Is(readErr, awscollect.ErrRateLimited):
				s.State = "rate_limited"
			case errors.Is(readErr, awscollect.ErrQuarantine):
				s.State = "quarantined"
			}
			run.Error = s.State
		} else {
			run.Result, run.Coverage = model.IngestResultSuccess, model.IngestCoverageFull
			s.State, s.LastSuccess, s.Through, s.Count = "success", done, s.AttemptedAt, new(len(versions))
		}
		if !s.Through.IsZero() {
			run.Cursor = s.Through.Format(time.RFC3339Nano)
		}
		if err := insertIngestRun(ctx, tx, run); err != nil {
			return err
		}
		if readErr == nil {
			opts := adapter.AWSOptions{Scope: t.Scope, RunID: id, ObservedAt: done}
			if err := projectAWS(ctx, tx, opts, versions, false); err != nil {
				return err
			}
		}
		return saveAWSState(ctx, tx, t, s, false)
	})
}

// AcceptEvent acknowledges only after commit. An identical redelivery checks
// its receipt; a conflicting reuse of an event ID must be quarantined.
func (c *AWSCollector) AcceptEvent(ctx context.Context, target awscollect.Target, body []byte) error {
	if !slices.Contains(c.targets, target) {
		return awscollect.ErrQuarantine
	}
	id, err := securityID()
	if err != nil {
		return err
	}
	event, err := awscollect.ParseEvent(target, body, c.now().UTC(), id)
	if err != nil {
		return err
	}
	return c.store.awsWrite(ctx, func(tx *sql.Tx) error {
		var digest string
		err := tx.QueryRowContext(ctx, `SELECT digest FROM aws_event_receipts WHERE event_key=?`, event.Key).Scan(&digest)
		if err == nil {
			if digest != event.Digest {
				return awscollect.ErrQuarantine
			}
			return nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("read AWS event receipt: %w", err)
		}
		s, err := readAWSState(ctx, tx, target)
		if err != nil {
			return err
		}
		at := c.now().UTC()
		if at.Before(s.RegisteredAt) || at.Before(s.LastEvent) || at.Before(s.LastSuccess) {
			return ErrIngestConflict
		}
		run := model.IngestRun{ID: id, Connector: target.Source, Scope: target.Key() + "/events", StartedAt: at, FinishedAt: &at,
			Result: model.IngestResultSuccess, Coverage: model.IngestCoveragePartial}
		if err := insertIngestRun(ctx, tx, run); err != nil {
			return err
		}
		opts := adapter.AWSOptions{Scope: target.Scope, RunID: id, ObservedAt: at}
		if err := projectAWS(ctx, tx, opts, event.Batch.Versions(), true); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO aws_event_receipts(event_key,digest,run_id) VALUES(?,?,?)`, event.Key, event.Digest, id); err != nil {
			return fmt.Errorf("save AWS event receipt: %w", err)
		}
		s.LastEvent = at
		return saveAWSState(ctx, tx, target, s, false)
	})
}
