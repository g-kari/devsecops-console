package web

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/g-kari/dependabot-alert-notice/internal/coverage"
	"github.com/g-kari/dependabot-alert-notice/internal/store"
)

const (
	connectorCoverageAPI   = "/api/v2/connectors/coverage"
	connectorInventoryPath = "/integrations/inventory"
)

func (s *Server) connectorCoverage(ctx context.Context, q store.ConnectorStatusQuery) (store.ConnectorCoveragePage, error) {
	page, err := s.store.QueryConnectorCoverage(ctx, q)
	if err != nil || page.HasHistory || q.Source != "dependabot" {
		return page, err
	}
	// Only the current settings are available on legacy installations. They
	// cannot supply a principal, an effective interval, or an attempt binding.
	snapshot := s.configuredCoverageSettings()
	if snapshot == nil {
		return page, nil
	}
	inv, _, err := coverage.DependabotInputsFromSnapshot(snapshot)
	if err != nil {
		return page, nil
	}
	projection, err := coverage.Project(inv, nil, q.AsOf)
	if err != nil {
		return page, fmt.Errorf("project current targets: %w", err)
	}
	page.Basis, page.Revision = "current_settings", projection.ConfigRevision
	switch {
	case snapshot.Config.Targets == nil:
		page.InventoryState = "not_configured"
	case projection.InventoryState == coverage.InventoryKnownEmpty:
		page.InventoryState = "known_empty"
	default:
		page.InventoryState = "open"
	}
	var items []store.ConnectorCoverageItem
	add := func(kind, scope string) {
		items = append(items, store.ConnectorCoverageItem{ConnectorTarget: store.ConnectorTarget{Kind: kind, Scope: scope, Subject: "unknown"}, Status: "unknown"})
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
	for _, repo := range projection.Repositories {
		if repo.ExactScope != "" {
			add("repository", repo.ExactScope)
		} else {
			add("repository", repo.Key)
		}
	}
	page.ProjectTargets(items, q.Scope)
	return page, nil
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
