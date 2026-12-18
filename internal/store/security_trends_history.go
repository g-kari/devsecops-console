package store

import (
	"context"
	"database/sql"
	"fmt"
	"time"
)

const trendRunsSQL = `SELECT r.started_at,r.finished_at,r.result,r.coverage,r.scope,
    t.id,t.revision,e.result_count,
    CASE WHEN r.connector<>'dependabot' OR stamp.ingest_run_id IS NOT NULL THEN 'attempt'
         ELSE coalesce(origin.origin,'unknown') END
    FROM ingest_runs r
    LEFT JOIN dependabot_attempt_scope stamp ON stamp.ingest_run_id=r.id
    LEFT JOIN dependabot_run_origins origin ON origin.ingest_run_id=r.id
    LEFT JOIN connector_target_evidence e ON e.run_id=r.id
    LEFT JOIN connector_targets t ON t.id=e.target_id AND t.source=r.connector AND t.scope=r.scope
        AND e.permission_denied=0
    WHERE r.connector=? AND r.started_at>=? AND r.started_at<? LIMIT ?`

func readDailyCoverage(ctx context.Context, tx *sql.Tx, q TrendQuery, days []SecurityTrendDay) error {
	versions, err := dailyInventories(ctx, tx, q, days)
	if err != nil {
		return err
	}
	type scopeKey struct {
		day   int
		scope string
	}
	type targetKey struct {
		day int
		id  int64
	}
	scopes := map[scopeKey]bool{}
	verified := map[targetKey]bool{}
	err = q.readRows(ctx, tx, trendRunsSQL, maxTrendRuns, func(rows *sql.Rows) error {
		var raw, result, coverage, scope, origin string
		var finished sql.NullString
		var target, version, count sql.NullInt64
		if err := rows.Scan(&raw, &finished, &result, &coverage, &scope, &target, &version, &count, &origin); err != nil {
			return fmt.Errorf("scan receipt: %w", err)
		}
		start, err := connectorStatusTime(raw)
		if err != nil {
			return err
		}
		i := int(start.Sub(q.Start) / trendDay)
		d := &days[i]
		// Every receipt consumes the row budget. Only collection/import rows
		// contribute to scope counts, outcomes or verified inventory targets.
		if origin != "attempt" {
			if origin == "internal" {
				d.InternalReceipts++
			} else {
				d.UnknownReceipts++
			}
			return nil
		}
		full := d.FullReceipts
		if err := d.countReceipt(start, q.Start.AddDate(0, 0, i+1), finished, result, coverage); err != nil {
			return err
		}
		k := scopeKey{i, scope}
		if !scopes[k] {
			scopes[k] = true
			d.Scopes++
		}
		// A run with the same scope text is insufficient. Require a trusted
		// binding, a verified result count (including zero), and completion
		// inside this day. Repeated successes count once per target identity.
		if full < d.FullReceipts && d.InventoryState == "complete" && target.Valid && version.Valid && version.Int64 == versions[i] && count.Valid && count.Int64 >= 0 {
			tk := targetKey{i, target.Int64}
			if !verified[tk] {
				verified[tk] = true
				d.Verified++
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	for i := range days {
		days[i].classify()
	}
	return nil
}

// A denominator requires a single independent inventory covering the whole
// day. Neither current settings nor a successful receipt fills a gap.
func dailyInventories(ctx context.Context, tx *sql.Tx, q TrendQuery, days []SecurityTrendDay) ([]int64, error) {
	const maxVersions = 1024
	const query = `SELECT revision,valid_from,valid_until,state,target_count FROM connector_inventories
    WHERE source=? AND valid_from<? ORDER BY valid_from DESC LIMIT ?`
	rows, err := tx.QueryContext(ctx, query, q.Source, q.End.Format(inventoryClock), maxVersions+1)
	if err != nil {
		return nil, fmt.Errorf("query inventory versions: %w", err)
	}
	defer func() { _ = rows.Close() }()
	versions := make([]int64, len(days))
	var later time.Time
	n := 0
	for rows.Next() {
		var revision int64
		var from, until, state string
		var count int
		if err := rows.Scan(&revision, &from, &until, &state, &count); err != nil {
			return nil, fmt.Errorf("scan inventory: %w", err)
		}
		start, err1 := time.Parse(inventoryClock, from)
		end, err2 := time.Parse(inventoryClock, until)
		if err1 != nil || err2 != nil || !end.After(start) || (!later.IsZero() && end.After(later)) {
			return nil, ErrInvalidConnectorSnapshot
		}
		if !end.After(q.Start) {
			break
		}
		n++
		if n > maxVersions {
			return nil, ErrTrendLimit
		}
		later = start
		for i := range days {
			at := q.Start.AddDate(0, 0, i)
			if !at.Before(start) && !at.Add(trendDay).After(end) {
				days[i].InventoryState = state
				versions[i] = revision
				if state == "complete" {
					days[i].Expected = count
				}
			}
		}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate inventory: %w", err)
	}
	return versions, nil
}

// Read scalar fields in primary-key order, including pre-window revisions.
// At most one case and a cursor over the requested days are needed. A revision
// exactly at midnight belongs to the next day, even for a shortened deadline.
const trendCasesSQL = `SELECT case_id,revision,json_extract(body_json,'$.at'),
    json_extract(body_json,'$.due'),json_extract(body_json,'$.status'),
    coalesce(json_extract(body_json,'$.action'),'')
    FROM investigation_revisions ORDER BY case_id,revision LIMIT ?`

func readDailyCases(ctx context.Context, tx *sql.Tx, q TrendQuery, days []SecurityTrendDay) error {
	rows, err := tx.QueryContext(ctx, trendCasesSQL, maxTrendRevisions+1)
	if err != nil {
		return fmt.Errorf("query case history: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var id, status string
	var opened, last, due time.Time
	var cursor, revision, total int
	var closedOnce bool
	until := func(next time.Time) {
		for cursor < len(days) {
			end := q.Start.AddDate(0, 0, cursor+1)
			if end.After(next) {
				break
			}
			d := &days[cursor]
			if status != "" {
				d.HasCases = true
			}
			if status != "" && status != "closed" {
				d.Open++
				if due.Before(end) {
					d.Overdue++
				}
				d.OldestDays = max(d.OldestDays, int(end.Sub(opened)/trendDay))
			}
			cursor++
		}
	}
	for rows.Next() {
		total++
		if total > maxTrendRevisions {
			return ErrTrendLimit
		}
		var key, raw, deadline, state, action string
		var rev int
		if err := rows.Scan(&key, &rev, &raw, &deadline, &state, &action); err != nil {
			return fmt.Errorf("scan case revision: %w", err)
		}
		at, err1 := connectorStatusTime(raw)
		dueAt, err2 := connectorStatusTime(deadline)
		if err1 != nil || err2 != nil || key == "" {
			return fmt.Errorf("invalid case timestamps or identity")
		}
		if key != id {
			until(q.End)
			id, status, cursor, revision, opened, last = key, "", 0, 0, at, at
			closedOnce = false
		}
		reopened := status == "closed" && state == "in_progress" && action == "reopen"
		if rev != revision+1 || at.Before(last) || (status == "closed" && state != "closed" && !reopened) {
			return fmt.Errorf("inconsistent case revision history")
		}
		until(at)
		switch state {
		case "closed":
			// Reopening changes the backlog, but only the first closure counts
			// towards SLA, even when it predates the requested window.
			if !closedOnce && !at.Before(q.Start) && at.Before(q.End) {
				d := &days[at.Sub(q.Start)/trendDay]
				d.Closed++
				if at.Before(dueAt) {
					d.OnTime++
				}
				d.MeanHours += (at.Sub(opened).Hours() - d.MeanHours) / float64(d.Closed)
			}
			closedOnce = true
		case "new", "triaged", "in_progress":
		default:
			return fmt.Errorf("unknown case status")
		}
		status, due, revision, last = state, dueAt, rev, at
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("iterate case history: %w", err)
	}
	until(q.End)
	return nil
}
