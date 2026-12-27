package store

import (
	"context"
	"database/sql"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/model"
)

// TodayItem contains only public assignment and evidence labels, never case notes.
type TodayItem struct {
	ID, Name, Repository, Status                              string
	Severity                                                  model.Severity
	AlertNumber                                               int
	Owner                                                     int
	Due                                                       time.Time
	Overdue, Reopened, Escalated, Expired, Production, Review bool
	Reason                                                    string
}

// TodayPage groups owners within the current monitored snapshot before filtering.
type TodayPage struct {
	Items  []TodayItem
	Owners []int
	Total  int
}

// Use the existing earliest open case. Only compare observations belonging to
// this finding. Never treat an environment name alone as proof of a deployed version.
var todaySQL = `SELECT f.id,f.canonical_key,coalesce(a.native_id,''),f.severity,f.source_status,
 coalesce((SELECT CASE WHEN o.source='dependabot' THEN o.source_finding_id END
  FROM observations o WHERE o.finding_id=f.id ORDER BY ` + securityTimeDescending("o.observed_at") + `,o.id DESC LIMIT 1),''),
 CASE WHEN c.owner IS NULL THEN 0 ELSE dense_rank() OVER (ORDER BY c.owner IS NULL,c.owner) END,
 coalesce(c.due,''),coalesce(json_extract(x.value,'$.start'),''),coalesce(json_extract(x.value,'$.until'),''),coalesce(json_extract(x.value,'$.revoked'),''),
 EXISTS(SELECT 1 FROM finding_contexts fc WHERE fc.finding_id=f.id AND fc.asset_id=f.asset_id
  AND lower(trim(fc.environment)) IN ('production','prod','本番') AND fc.deployed_version<>''
  AND fc.deployed_version=json_extract(f.body_json,'$.installed_version') AND f.source_status='active'),
 coalesce((SELECT e.timestamp FROM events e JOIN observations o ON o.id=json_extract(e.body_json,'$.observation_id')
  AND o.finding_id=e.entity_id AND o.source=e.actor AND o.observed_at=e.timestamp
  AND o.ingest_run_id=json_extract(e.body_json,'$.ingest_run_id') AND o.fingerprint=e.after_ref
  WHERE e.entity_id=f.id AND e.event_type='finding.source_status_changed'
  AND json_extract(e.body_json,'$.previous_source_status')='resolved' AND json_extract(e.body_json,'$.next_source_status')='active'
  AND rtrim(e.timestamp,'Z')<=? ORDER BY rtrim(e.timestamp,'Z') DESC LIMIT 1),'')
 FROM `

// QueryToday orders monitored work before pagination. Owner -1 selects all,
// zero selects unassigned. It does not project private review decisions.
func (s *Store) QueryToday(ctx context.Context, at time.Time, owner int, filter string, limit, offset int) (TodayPage, error) {
	var page TodayPage
	if owner < -1 || !securityTime(at) || validateSecurityPagination(limit, offset) != nil || (filter != "" && filter != "overdue" && filter != "review") {
		return page, fmt.Errorf("invalid today query")
	}
	if err := s.lockSummaryRead(ctx); err != nil {
		return page, fmt.Errorf("wait for today's queue: %w", err)
	}
	defer s.mu.RUnlock()
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return page, fmt.Errorf("begin today's queue: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	scope, err := readFindingScope(ctx, tx)
	if err != nil {
		return page, err
	}
	args := append([]any{strings.TrimSuffix(at.UTC().Format(time.RFC3339Nano), "Z")}, scope.args...)
	rows, err := tx.QueryContext(ctx, todaySQL+scope.table+" f "+assignmentJoin+`
 LEFT JOIN assets a ON a.id=f.asset_id AND a.provider='github' AND a.type='repository'
 LEFT JOIN investigation_revisions rev ON rev.case_id=c.case_id AND rev.revision=(SELECT max(revision) FROM investigation_revisions WHERE case_id=c.case_id)
 LEFT JOIN json_each(rev.body_json,'$.exceptions') x ON x.key=f.id
 WHERE f.source_status IN ('active','unknown') LIMIT 50001`, args...)
	if err != nil {
		return page, fmt.Errorf("read today's queue: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var work []TodayItem
	var candidates int
	maxOwner := 0
	for rows.Next() {
		candidates++
		if candidates > 50000 {
			return TodayPage{}, fmt.Errorf("today queue exceeds 50000 findings")
		}
		var item TodayItem
		var sourceID, due, start, end, revoked, reopen string
		if err := rows.Scan(&item.ID, &item.Name, &item.Repository, &item.Severity, &item.Status, &sourceID, &item.Owner, &due, &start, &end, &revoked, &item.Production, &reopen); err != nil {
			return TodayPage{}, fmt.Errorf("scan today row: %w", err)
		}
		if suffix, ok := strings.CutPrefix(sourceID, item.Repository+":"); ok && item.Repository != "" {
			if n, err := strconv.Atoi(suffix); err == nil && n > 0 && strconv.Itoa(n) == suffix {
				item.AlertNumber = n
			}
		}
		maxOwner = max(maxOwner, item.Owner)
		if owner >= 0 && item.Owner != owner {
			continue
		}
		var period ExceptionRecord
		var reopened time.Time
		for _, pair := range []struct {
			raw string
			dst *time.Time
		}{{due, &item.Due}, {start, &period.Start}, {end, &period.Until}, {revoked, &period.Revoked}, {reopen, &reopened}} {
			if pair.raw != "" {
				*pair.dst, err = time.Parse(time.RFC3339Nano, pair.raw)
				if err != nil {
					return TodayPage{}, fmt.Errorf("parse today evidence: %w", err)
				}
			}
		}
		item.Overdue = !item.Due.IsZero() && !at.Before(item.Due)
		item.Reopened = !reopened.IsZero() && item.Status == "active"
		if !period.Until.IsZero() {
			switch period.State(at) {
			case "expired":
				item.Expired = true
				item.Review = true
			case "in_period":
				item.Escalated, err = severityRaised(ctx, tx, item.ID, period.Start, at)
				if err != nil {
					return TodayPage{}, err
				}
				item.Review = item.Escalated || (item.Reopened && !reopened.Before(period.Start))
			}
		}
		if filter == "overdue" && !item.Overdue || filter == "review" && !item.Review {
			continue
		}
		work = append(work, item)
	}
	if err := rows.Err(); err != nil {
		return TodayPage{}, fmt.Errorf("iterate today queue: %w", err)
	}
	if err := rows.Close(); err != nil {
		return TodayPage{}, fmt.Errorf("close today queue: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return TodayPage{}, fmt.Errorf("finish today queue: %w", err)
	}
	for i := 1; i <= maxOwner; i++ {
		page.Owners = append(page.Owners, i)
	}
	slices.SortFunc(work, compareToday)
	page.Total = len(work)
	page.Items = work[min(offset, len(work)):min(offset+limit, len(work))]
	for i := range page.Items {
		page.Items[i].Reason = page.Items[i].reason()
	}
	return page, nil
}

func severityRank(s string) int {
	switch s {
	case "critical":
		return 4
	case "high":
		return 3
	case "medium", "moderate":
		return 2
	case "low":
		return 1
	}
	return 0
}

// Retain an observed increase even after severity returns to its initial level.
func severityRaised(ctx context.Context, tx *sql.Tx, id string, start, at time.Time) (bool, error) {
	rows, err := tx.QueryContext(ctx, `SELECT observed_at,coalesce(json_extract(body_json,'$.observed_severity'),'')
 FROM observations WHERE finding_id=? ORDER BY `+securityTimeDescending("observed_at")+`,id DESC`, id)
	if err != nil {
		return false, fmt.Errorf("read severity history: %w", err)
	}
	defer func() { _ = rows.Close() }()
	peak := 0
	for rows.Next() {
		var raw, level string
		if err := rows.Scan(&raw, &level); err != nil {
			return false, fmt.Errorf("scan severity history: %w", err)
		}
		observed, err := time.Parse(time.RFC3339Nano, raw)
		if err != nil {
			return false, fmt.Errorf("parse observation time: %w", err)
		}
		if observed.After(at) {
			continue
		}
		rank := severityRank(level)
		if !observed.After(start) {
			return rank > 0 && peak > rank, nil
		}
		peak = max(peak, rank)
	}
	if err := rows.Err(); err != nil {
		return false, fmt.Errorf("iterate severity history: %w", err)
	}
	return false, nil
}

func compareToday(a, b TodayItem) int {
	for _, pair := range [][2]bool{{a.Review, b.Review}, {a.Overdue, b.Overdue}, {a.Reopened, b.Reopened}, {a.Production, b.Production}} {
		if pair[0] != pair[1] {
			if pair[0] {
				return -1
			}
			return 1
		}
	}
	if a.Due.IsZero() != b.Due.IsZero() {
		if b.Due.IsZero() {
			return -1
		}
		return 1
	}
	if d := a.Due.Compare(b.Due); d != 0 {
		return d
	}
	// Unknown severity needs verification alongside the highest band.
	rank := func(s model.Severity) int {
		n := severityRank(string(s))
		if n == 0 {
			return 4
		}
		return n
	}
	if d := rank(b.Severity) - rank(a.Severity); d != 0 {
		return d
	}
	return strings.Compare(a.ID, b.ID)
}

func (i TodayItem) reason() string {
	var parts []string
	if i.Review {
		parts = append(parts, "再審査")
	}
	if i.Expired {
		parts = append(parts, "例外期限切れ")
	}
	if i.Escalated {
		parts = append(parts, "重要度上昇")
	}
	if i.Overdue {
		parts = append(parts, "期限超過")
	}
	if i.Reopened {
		parts = append(parts, "再発履歴")
	}
	if i.Status == "unknown" {
		parts = append(parts, "検出状態不明")
	}
	if i.Production {
		parts = append(parts, "本番配備版と一致（手入力）")
	} else {
		parts = append(parts, "本番影響未確認")
	}
	return strings.Join(parts, "・")
}
