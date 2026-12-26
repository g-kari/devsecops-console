package web

import (
	"errors"
	"net/http"
	"net/url"
	"slices"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/config"
	"github.com/g-kari/dependabot-alert-notice/internal/coverage"
	"github.com/g-kari/dependabot-alert-notice/internal/model"
	"github.com/g-kari/dependabot-alert-notice/internal/store"
)

const configuredCoveragePath = "/integrations/coverage"

type configuredCoveragePage struct {
	Title, Notice, ToggleURL                string
	PreviousURL, NextURL                    string
	Revision                                uint64
	AsOf                                    time.Time
	Interval                                time.Duration
	OwnerWide, ReviewOnly                   bool
	Explicit, Review, Matching, First, Last int
	Rows                                    []configuredCoverageRow
}

type configuredCoverageRow struct {
	Scope, Label, Reason, HistoryURL string
	RecordedAt                       time.Time
	Old, Failed, Review              bool
}

// Copy only the fields needed to apply the monitoring policy. In particular,
// credentials and unrelated integration settings never reach the projection.
func (s *Server) configuredCoverageSettings() *config.Snapshot {
	s.cfgMu.RLock()
	defer s.cfgMu.RUnlock()
	if s.cfg == nil {
		return nil
	}
	snapshot := &config.Snapshot{Revision: s.cfg.ConfigRevision}
	snapshot.Config.PollInterval = s.cfg.PollInterval
	snapshot.Config.Targets = slices.Clone(s.cfg.Targets)
	for i := range snapshot.Config.Targets {
		snapshot.Config.Targets[i].Excludes = slices.Clone(s.cfg.Targets[i].Excludes)
	}
	return snapshot
}

func (s *Server) handleConfiguredCoverage(w http.ResponseWriter, r *http.Request) {
	if !s.nativeFindingsGET(w, r) {
		return
	}
	values, err := parseFindingsAPIValues(r.URL.RawQuery, "as_of", "review", "limit", "offset")
	if err != nil || (values.Has("review") && values.Get("review") != "1") {
		s.nativeConsoleError(w, r, http.StatusBadRequest)
		return
	}
	limit, offset, err := findingsAPIPagination(values)
	if err != nil {
		s.nativeConsoleError(w, r, http.StatusBadRequest)
		return
	}
	at := s.consoleTime()
	if values.Has("as_of") {
		query, _, err := parseConsoleIntegrationQuery(url.Values{"as_of": {values.Get("as_of")}}.Encode())
		if err != nil {
			s.nativeConsoleError(w, r, http.StatusBadRequest)
			return
		}
		at = query.AsOf
	}
	snapshot := s.configuredCoverageSettings()
	if snapshot == nil {
		s.nativeConsoleError(w, r, http.StatusInternalServerError)
		return
	}
	projection, readErr := coverage.ProjectConfiguredDependabot(r.Context(), snapshot, s.store, at)
	if projection.ConfigRevision == nil {
		s.nativeConsoleError(w, r, http.StatusInternalServerError)
		return
	}
	// Discard a stale snapshot if the targets changed during the history read.
	s.cfgMu.RLock()
	changed := s.cfg == nil || s.cfg.ConfigRevision != snapshot.Revision
	s.cfgMu.RUnlock()
	if changed {
		s.nativeConsoleError(w, r, http.StatusConflict)
		return
	}
	data := configuredCoveragePage{
		Title: "設定対象と収集記録", Revision: snapshot.Revision, AsOf: projection.AsOf,
		Interval: snapshot.Config.PollInterval, OwnerWide: projection.InventoryState == coverage.InventoryOwnerScopeOpen,
		ReviewOnly: values.Has("review"), Explicit: len(projection.Repositories),
	}
	switch {
	case errors.Is(readErr, store.ErrConfiguredDependabotScopeLimit):
		data.Notice = "照合対象が一括読み取りの上限（250件）を超えました。設定だけを表示しています。"
	case readErr != nil:
		data.Notice = "収集記録を読み取れません。設定だけを表示しています。"
	}
	// Filter after the complete, bounded read. A page boundary must never
	// cause the projection to report a missing attempt.
	for _, repository := range projection.Repositories {
		row := describeConfiguredCoverage(repository, data.AsOf, data.Interval)
		if row.Review {
			data.Review++
		} else if data.ReviewOnly {
			continue
		}
		data.Matching++
		if data.Matching > offset && len(data.Rows) < limit {
			data.Rows = append(data.Rows, row)
		}
	}
	if len(data.Rows) != 0 {
		data.First, data.Last = offset+1, offset+len(data.Rows)
	}
	values.Set("as_of", nativeFindingTime(at))
	data.PreviousURL, data.NextURL = nativeFindingPagination(configuredCoveragePath, values, data.Matching, limit, offset)
	values.Del("offset")
	if data.ReviewOnly {
		values.Del("review")
	} else {
		values.Set("review", "1")
	}
	data.ToggleURL = configuredCoveragePath + "?" + values.Encode()
	s.renderNativeFindings(w, r, http.StatusOK, "configured_coverage.html", data)
}

func describeConfiguredCoverage(repo coverage.Repository, at time.Time, interval time.Duration) configuredCoverageRow {
	row := configuredCoverageRow{Scope: repo.ExactScope, Review: true}
	if row.Scope == "" {
		row.Scope = repo.Key
	}
	run := repo.LatestAttempt
	if run != nil {
		row.RecordedAt = run.StartedAt
		if run.FinishedAt != nil {
			row.RecordedAt = *run.FinishedAt
		}
		row.Old = !run.Future && interval > 0 && at.Sub(row.RecordedAt) > interval
		row.HistoryURL = "/integrations?" + url.Values{"as_of": {nativeFindingTime(at)}, "scope": {repo.ExactScope}, "source": {"dependabot"}}.Encode()
	}
	switch repo.AttemptState {
	case coverage.AttemptNotRecorded:
		row.Label = "記録なし"
		row.Reason = "未取得か記録が残っていないかを区別できません。対象の設定と収集履歴を確認してください。"
	case coverage.AttemptAmbiguousScope:
		row.Label = "表記の重複"
		row.Reason = "設定に大文字と小文字の異なる名前があるため、記録を割り当てていません。"
	case coverage.AttemptRecordedFailure:
		row.Label, row.Failed = "取得失敗", true
		row.Reason = "最新の試行が失敗しました。最後の成功時刻と照らし合わせてください。"
	case coverage.AttemptRecordedRunning:
		row.Label = "完了記録なし"
		row.Reason = "開始だけが記録されています。現在も実行中かは不明です。"
	case coverage.AttemptRecordedFuture:
		row.Label = "時刻を確認"
		row.Reason = "評価時点より後の記録です。評価時点の状態は不明です。"
	case coverage.AttemptRecordedFull:
		row.Label = "全範囲の成功記録"
		row.Review = row.Old || interval <= 0
		if interval <= 0 {
			row.Reason = "有効な収集間隔が未設定のため、鮮度を判定できません。設定値を確認してください。"
		}
	case coverage.AttemptRecordedSuccess, coverage.AttemptRecordedPartial:
		if repo.AttemptState == coverage.AttemptRecordedPartial || (run != nil && run.Coverage == model.IngestCoveragePartial) {
			row.Label = "一部取得"
			row.Reason = "今回の収集範囲と対象外になった項目を確認してください。"
		} else {
			row.Label = "成功・範囲不明"
			row.Reason = "成功記録はありますが、取得範囲は分かりません。"
		}
	default:
		row.Label = "確認不可"
		row.Reason = "取得結果を判定できません。"
	}
	return row
}
