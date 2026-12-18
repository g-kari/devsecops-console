package web

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/config"
	"github.com/g-kari/dependabot-alert-notice/internal/coverage"
	"github.com/g-kari/dependabot-alert-notice/internal/store"
)

const (
	connectorCoverageAPI   = "/api/v2/connectors/coverage"
	connectorInventoryPath = "/integrations/inventory"
)

func (s *Server) connectorCoverage(ctx context.Context, q store.ConnectorStatusQuery) (store.ConnectorCoveragePage, error) {
	page, err := s.store.QueryConnectorCoverage(ctx, q)
	if err != nil || q.Source != "dependabot" || (page.HasHistory && (page.Basis != "saved_settings" || page.ValidUntil != nil)) {
		return page, err
	}
	snapshot := s.configuredCoverageSettings()
	settings := dependabotSettings(snapshot)
	if page.Basis == "saved_settings" {
		// Don't display the last saved revision as active after a failed
		// database write, an out-of-band edit, or a clock reversal.
		if snapshot == nil || !page.MatchesSavedSettings(settings) || page.AsOf.After(s.consoleTime()) {
			return store.ConnectorCoveragePage{Source: q.Source, AsOf: page.AsOf, Basis: "saved_settings", InventoryState: "unknown", HasHistory: true, Limit: q.Limit, Offset: q.Offset, Groups: []store.ConnectorCoverageGroup{}, Items: []store.ConnectorCoverageItem{}}, nil
		}
		return page, nil
	}
	if snapshot == nil {
		return page, nil
	}
	page.Basis, page.Revision, page.InventoryState = "current_settings", &settings.Revision, settings.State
	if page.InventoryState == "complete" {
		page.InventoryState = "open"
	}
	page.ProjectSettingsTargets(settings.Targets, q.Scope)
	return page, nil
}

// dependabotSettings consumes only the monitoring policy. A configured login
// or credential source cannot prove who actually collected a receipt.
func dependabotSettings(snapshot *config.Snapshot) store.DependabotSettings {
	d := store.DependabotSettings{State: "unknown"}
	if snapshot == nil {
		return d
	}
	d.Revision = snapshot.Revision
	inv, scopes, err := coverage.DependabotInputsFromSnapshot(snapshot)
	if err != nil || len(scopes) != len(inv.ExplicitScopes) {
		// Record an unknown boundary instead of carrying stale names forward.
		return d
	}
	switch {
	case snapshot.Config.Targets == nil:
		d.State = "not_configured"
	case inv.HasOwnerWideScopes:
		d.State = "open"
	case len(scopes) == 0:
		d.State = "known_empty"
	default:
		d.State = "complete"
	}
	add := func(kind, scope string) {
		d.Targets = append(d.Targets, store.ConnectorTarget{Kind: kind, Scope: scope, Subject: "unknown"})
	}
	var owners []string
	for _, t := range snapshot.Config.Targets {
		if t.Repo == "" {
			owners = append(owners, t.Owner)
		}
	}
	slices.Sort(owners)
	for _, owner := range slices.Compact(owners) {
		add("owner", owner)
	}
	for _, scope := range scopes {
		add("repository", scope)
	}
	return d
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
	Title, APIURL, PreviousURL, NextURL string
	Page                                store.ConnectorCoveragePage
	Sources                             []string
	Scope                               string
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
	page, err := s.connectorCoverage(r.Context(), q)
	if err != nil {
		s.nativeConsoleError(w, r, http.StatusInternalServerError)
		return
	}
	values := consoleIntegrationValues(q)
	data := connectorInventoryView{Title: "設定対象台帳", Page: page, Scope: q.Scope, APIURL: connectorCoverageAPI + "?" + values.Encode(),
		Sources: []string{"dependabot", "github_code_scanning", "github_secret_scanning", "trivy", "epss_offline", "epss_feed", "kev_offline", "kev_feed"}}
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
