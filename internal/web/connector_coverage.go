package web

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"

	"strings"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/config"

	"github.com/g-kari/dependabot-alert-notice/internal/store"
)

const (
	connectorCoverageAPI   = "/api/v2/connectors/coverage"
	connectorInventoryPath = "/integrations/inventory"
)

func (s *Server) connectorCoverage(ctx context.Context, q store.ConnectorStatusQuery) (store.ConnectorCoveragePage, error) {
	return s.store.MonitoringCoverage(ctx, q, s.configuredCoverageSettings(), s.consoleTime())
}

func dependabotSettings(snapshot *config.Snapshot) store.DependabotSettings {
	return store.MonitoringSettings(snapshot)
}

// settingsAppliedLocked runs after a successful configuration save and
// installation under cfgMu. The file has already committed at this point.
func (s *Server) settingsAppliedLocked(ctx context.Context) {
	if s.cfgPath != "" {
		at := s.consoleTime()
		settings := dependabotSettings(&config.Snapshot{Revision: s.cfg.ConfigRevision, Config: config.Config{Targets: s.cfg.Targets}})
		saveCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
		defer cancel()
		if err := s.store.SaveDependabotSettings(saveCtx, settings, at); err != nil {
			// Don't report a failed YAML save or log database contents.
			slog.WarnContext(ctx, "設定を保存しましたが監視対象の履歴を記録できませんでした", "revision", settings.Revision)
		}
	}
	s.notifyRiskConfigChanged()
}

func (s *Server) handleConnectorCoverageAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		findingsAPIError(w, http.StatusMethodNotAllowed, "method_not_allowed")
		return
	}
	query, ok := parseConnectorQuery(r.URL.RawQuery, store.IsConnectorStatusSourceV2)
	if !ok || query.Source == "" {
		findingsAPIError(w, http.StatusBadRequest, "invalid_query")
		return
	}
	page, err := s.connectorCoverage(r.Context(), query)
	if errors.Is(err, store.ErrInvalidConnectorSnapshot) {
		findingsAPIError(w, http.StatusUnprocessableEntity, "invalid_snapshot")
		return
	}
	if err != nil {
		findingsAPIError(w, http.StatusInternalServerError, "internal_error")
		return
	}
	writeFindingsAPIJSON(w, http.StatusOK, page)
}

type connectorInventoryView struct {
	Title, APIURL, PreviousURL, NextURL, Summary, RecordsURL, RecordsLabel string
	Page                                                                   store.ConnectorCoveragePage
	Sources                                                                []string
	Scope                                                                  string
}

func (s *Server) handleConnectorInventory(w http.ResponseWriter, r *http.Request) {
	if !s.nativeFindingsGET(w, r) {
		return
	}
	raw := r.URL.RawQuery
	if raw == "" {
		raw = url.Values{"source": {"dependabot"}, "as_of": {nativeFindingTime(s.consoleTime())}}.Encode()
	}
	q, ok := parseConnectorQuery(raw, store.IsConnectorStatusSourceV2)
	if !ok || q.Source == "" {
		s.nativeConsoleError(w, r, http.StatusBadRequest)
		return
	}
	snapshot := s.configuredCoverageSettings()
	page, err := s.store.MonitoringCoverage(r.Context(), q, snapshot, s.consoleTime())
	if err != nil {
		s.nativeConsoleError(w, r, http.StatusInternalServerError)
		return
	}
	values := consoleIntegrationValues(q)
	data := connectorInventoryView{Title: "設定対象台帳", Page: page, Scope: q.Scope, APIURL: connectorCoverageAPI + "?" + values.Encode(),
		Sources: []string{"dependabot", "github_code_scanning", "github_secret_scanning", "trivy", "epss_offline", "epss_feed", "kev_offline", "kev_feed"}}
	records := consoleIntegrationValues(store.ConnectorStatusQuery{Source: q.Source, AsOf: q.AsOf, Scope: q.Scope, Limit: q.Limit})
	data.RecordsLabel = "取得実行の記録"
	data.RecordsURL = "/integrations?" + records.Encode()
	if !store.IsConnectorStatusSource(q.Source) {
		data.RecordsLabel = "取得実行の記録（JSON）"
		data.RecordsURL = "/api/v2/connectors/status?" + records.Encode()
	}
	if snapshot != nil {
		data.Summary = page.MonitoringSummary(snapshot.Config.Targets)
	}
	data.PreviousURL, data.NextURL = nativeFindingPagination(connectorInventoryPath, values, page.Total, q.Limit, q.Offset)
	s.renderNativeFindings(w, r, http.StatusOK, "connector_inventory.html", data)
}

func inventoryRate(rate float64) string {
	if rate > 0 && rate < 0.001 {
		return "0.1% 未満"
	}
	if rate < 1 && rate > 0.999 {
		return "99.9% 超"
	}
	return strings.TrimSuffix(fmt.Sprintf("%.1f", 100*rate), ".0") + "%"
}

func inventoryLabel(key string) string {
	return map[string]string{
		"repository": "リポジトリ", "owner": "オーナー", "container_image": "コンテナイメージ", "filesystem": "ファイルシステム", "cve_selection": "CVE 選択",
		"not_configured": "未設定", "known_empty": "設定済み・対象なし", "complete": "対象確定", "open": "対象の総数は不明",
		"not_collected": "未取得", "partial": "一部取得", "failed": "取得失敗", "permission_denied": "権限不足", "success_zero": "正常・検出ゼロ", "success": "取得成功", "unknown": "不明",
	}[key]
}
