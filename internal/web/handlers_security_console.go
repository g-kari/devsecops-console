package web

import (
	"context"
	"errors"
	"fmt"
	"html/template"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/g-kari/dependabot-alert-notice/internal/awswire"
	"github.com/g-kari/dependabot-alert-notice/internal/store"
)

type nativeOverviewPage struct {
	Title           string
	Overview        store.SecurityOverview
	Collections     store.ConnectorStatusPage
	CollectionError bool
	CollectionsURL  string
}
type nativeAssetsPage struct {
	Title                    string
	Query                    store.ConsoleAssetQuery
	Page                     store.ConsoleAssetPage
	PreviousURL, NextURL     string
	PreviousRange, NextRange string
}

// AppliedFilterCount counts the exact-match fields inside the disclosure.
func (p nativeAssetsPage) AppliedFilterCount() int {
	q := p.Query
	count := 0
	for _, value := range []string{q.Provider, q.Account, q.Region, q.Environment, q.Criticality, q.Source} {
		if value != "" {
			count++
		}
	}
	return count
}

type nativeAssetPage struct {
	Title                                      string
	Detail                                     store.ConsoleAssetDetail
	Query                                      store.FindingQuery
	Rows                                       []nativeFindingRow
	PreviousURL, NextURL, FindingsURL, BackURL string
	PreviousRange, NextRange                   string
}
type nativeIntegrationsPage struct {
	Title                        string
	Query                        store.ConnectorStatusQuery
	Page                         store.ConnectorStatusPage
	AWS                          store.AWSCollectionPage
	HasEvaluation                bool
	InvalidAsOf                  string
	PreviousURL, NextURL, APIURL string
}

func nativeConsolePath(path string) bool {
	for _, root := range []string{"/findings", "/security", "/assets", "/integrations"} {
		if path == root || strings.HasPrefix(path, root+"/") {
			return true
		}
	}
	return false
}

func overviewPrefetch(r *http.Request) bool {
	for _, header := range []string{"Sec-Purpose", "Purpose"} {
		for _, value := range r.Header.Values(header) {
			purpose, _, _ := strings.Cut(value, ";")
			if strings.EqualFold(strings.TrimSpace(purpose), "prefetch") {
				return true
			}
		}
	}
	return false
}

func (s *Server) overviewUnavailable(w http.ResponseWriter, r *http.Request, title, message string) {
	s.renderNativeFindings(w, r, http.StatusServiceUnavailable, "findings_error.html", struct {
		Title, Message string
		Status         int
	}{title, message, http.StatusServiceUnavailable})
}

// Give the normal 8s query deadline time to render an actionable error. If
// a driver is still unwinding, bound the HTTP wait independently of that work.
func (s *Server) overviewHandler(limit time.Duration) http.Handler {
	bounded := http.TimeoutHandler(http.HandlerFunc(s.handleNativeOverview), limit,
		`<!doctype html><html lang="ja"><meta charset="utf-8"><title>概要</title><h1>概要の読み込みを中断しました</h1><p><a href="/security">概要を再読み込み</a>　<a href="/findings">対応一覧へ</a></p></html>`)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Context().Err() != nil {
			w.Header().Set("Retry-After", "5")
			s.overviewUnavailable(w, r, "概要の読み込みを中断しました", "しばらく待ってから概要を再読み込みしてください。")
			return
		}
		bounded.ServeHTTP(w, r)
	})
}

func (s *Server) registerSecurityConsole(mux *http.ServeMux) {
	mux.Handle("GET /security", s.overviewHandler(9*time.Second))
	mux.Handle("GET /security/trends", http.TimeoutHandler(http.HandlerFunc(s.handleSecurityTrends), 6*time.Second, "履歴の集計を中断しました。期間を短くして再試行してください。"))
	mux.HandleFunc("GET /assets", s.handleNativeAssets)
	mux.HandleFunc("GET /assets/{id}", s.handleNativeAsset)
	mux.HandleFunc("GET /integrations", s.handleNativeIntegrations)
	mux.HandleFunc("GET /integrations/coverage", s.handleConfiguredCoverage)
	mux.HandleFunc("GET "+connectorInventoryPath, s.handleConnectorInventory)
	for _, path := range []string{"/security/", "/assets/", "/integrations/"} {
		mux.HandleFunc("GET "+path, func(w http.ResponseWriter, r *http.Request) {
			if s.nativeFindingsGET(w, r) {
				s.nativeConsoleError(w, r, http.StatusNotFound)
			}
		})
	}
}

func (s *Server) consoleTime() time.Time {
	if s.consoleNow != nil {
		return s.consoleNow().UTC()
	}
	return time.Now().UTC()
}

func (s *Server) nativeConsoleError(w http.ResponseWriter, r *http.Request, status int) {
	message := "画面を読み込めません。時間をおいて再度お試しください。"
	if status == http.StatusBadRequest {
		message = "検索条件、評価時点またはページ指定が無効です。条件を確認してください。"
	}
	if status == http.StatusNotFound {
		message = "指定された画面または Asset は見つかりません。一覧を確認してください。"
	}
	s.renderNativeFindings(w, r, status, "findings_error.html", struct {
		Title, Message string
		Status         int
	}{"読み取り画面を確認できません", message, status})
}

func (s *Server) handleNativeOverview(w http.ResponseWriter, r *http.Request) {
	if !s.nativeFindingsGET(w, r) {
		return
	}
	if r.URL.Query().Has("today") {
		s.handleToday(w, r)
		return
	}
	if _, err := parseFindingsAPIValues(r.URL.RawQuery); err != nil {
		s.nativeConsoleError(w, r, http.StatusBadRequest)
		return
	}
	at := s.consoleTime()
	started := time.Now()
	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()
	overview, err := s.store.QuerySecurityOverview(ctx, at)
	if r.Context().Err() != nil {
		return
	}
	summary := time.Since(started)
	w.Header().Set("Server-Timing", fmt.Sprintf("overview;dur=%d", summary.Milliseconds()))
	if err != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			slog.WarnContext(r.Context(), "Overview deadline reached", "elapsed_ms", summary.Milliseconds())
			w.Header().Set("Retry-After", "5")
			s.overviewUnavailable(w, r, "概要の集計に時間がかかっています", "集計を中断しました。しばらく待ってから概要を再読み込みするか、対応一覧を開いてください。")
			return
		}
		slog.ErrorContext(r.Context(), "Security overview read failed", "error", err)
		s.nativeConsoleError(w, r, http.StatusInternalServerError)
		return
	}
	data := nativeOverviewPage{Title: "Overview", Overview: overview}
	// Keep a slow optional summary from blocking an already available overview.
	collectionCtx, stop := context.WithTimeout(ctx, 2*time.Second)
	defer stop()
	collectionStart := time.Now()
	data.Collections, err = s.store.QueryConnectorStatusPage(collectionCtx, store.ConnectorStatusQuery{AsOf: at, Limit: 5})
	if r.Context().Err() != nil {
		return
	}
	collection := time.Since(collectionStart)
	w.Header().Add("Server-Timing", fmt.Sprintf("collections;dur=%d", collection.Milliseconds()))
	if summary+collection >= time.Second {
		slog.WarnContext(r.Context(), "Slow overview", "overview_ms", summary.Milliseconds(), "collections_ms", collection.Milliseconds())
	}
	data.CollectionError = err != nil
	if err != nil {
		slog.ErrorContext(r.Context(), "Overview collection summary read failed", "error", err)
	}
	data.CollectionsURL = "/integrations?" + url.Values{"as_of": {at.Format(time.RFC3339Nano)}}.Encode()
	s.renderNativeFindings(w, r, http.StatusOK, "security_overview.html", data)
}

func parseConsoleAssetQuery(raw string) (store.ConsoleAssetQuery, error) {
	values, err := parseFindingsAPIValues(raw, "q", "provider", "account", "region", "environment", "criticality", "source", "limit", "offset")
	if err != nil {
		return store.ConsoleAssetQuery{}, err
	}
	limit, offset, err := findingsAPIPagination(values)
	if err != nil {
		return store.ConsoleAssetQuery{}, err
	}
	query := store.ConsoleAssetQuery{Search: values.Get("q"), Provider: values.Get("provider"), Account: values.Get("account"), Region: values.Get("region"), Environment: values.Get("environment"), Criticality: values.Get("criticality"), Source: values.Get("source"), Limit: limit, Offset: offset}
	// Convert an exact regional ARN to the stored native digest before
	// rendering search fields, navigation links or return URLs.
	if query.Provider == "aws" && strings.HasPrefix(query.Search, "arn:") {
		parts := strings.SplitN(query.Search, ":", 6)
		if len(parts) != 6 {
			return store.ConsoleAssetQuery{}, errors.New("invalid regional ARN")
		}
		scope := awswire.Scope{Partition: parts[1], Account: parts[4], Region: parts[3]}
		if _, ok := scope.RegionalARN(query.Search); !ok || !scope.Valid() ||
			(query.Account != "" && query.Account != scope.Account) || (query.Region != "" && query.Region != scope.Region) {
			return store.ConsoleAssetQuery{}, errors.New("invalid regional ARN scope")
		}
		query.Account, query.Region, query.Search = scope.Account, scope.Region, scope.AssetKey(query.Search)
	}
	if err := store.ValidateConsoleAssetQuery(query); err != nil {
		return store.ConsoleAssetQuery{}, err
	}
	if err := validateConsoleAssetReturnBudget(consoleAssetValues(query), findingsAPIMaxRawQuery, findingsAPIMaxLimit, findingsAPIMaxOffset); err != nil {
		return store.ConsoleAssetQuery{}, err
	}
	return query, nil
}
func consoleAssetValues(query store.ConsoleAssetQuery) url.Values {
	values := url.Values{"limit": {strconv.Itoa(query.Limit)}, "offset": {strconv.Itoa(query.Offset)}}
	for key, value := range map[string]string{"q": query.Search, "provider": query.Provider, "account": query.Account, "region": query.Region, "environment": query.Environment, "criticality": query.Criticality, "source": query.Source} {
		if value != "" {
			values.Set(key, value)
		}
	}
	return values
}
func assetPageRange(offset, limit, total int) string {
	first, last := offset+1, min(offset+limit, total)
	if first == last {
		return fmt.Sprintf("%d件目", first)
	}
	return fmt.Sprintf("%d件目から%d件目", first, last)
}

func (s *Server) handleNativeAssets(w http.ResponseWriter, r *http.Request) {
	if !s.nativeFindingsGET(w, r) {
		return
	}
	query, err := parseConsoleAssetQuery(r.URL.RawQuery)
	if err != nil {
		s.nativeConsoleError(w, r, http.StatusBadRequest)
		return
	}
	page, err := s.store.QueryConsoleAssetsPage(r.Context(), query)
	if err != nil {
		slog.ErrorContext(r.Context(), "Console assets read failed", "error", err)
		s.nativeConsoleError(w, r, http.StatusInternalServerError)
		return
	}
	data := nativeAssetsPage{Title: "Assets", Query: query, Page: page}
	data.PreviousURL, data.NextURL = nativeFindingPagination("/assets", consoleAssetValues(query), page.Total, page.Limit, page.Offset)
	previous := max(0, page.Offset-page.Limit)
	if previous >= page.Total {
		data.PreviousURL = ""
	} else if data.PreviousURL != "" {
		data.PreviousRange = assetPageRange(previous, page.Limit, page.Total)
	}
	if data.NextURL != "" {
		data.NextRange = assetPageRange(page.Offset+page.Limit, page.Limit, page.Total)
	}
	s.renderNativeFindings(w, r, http.StatusOK, "assets.html", data)
}
func (s *Server) handleNativeAsset(w http.ResponseWriter, r *http.Request) {
	if !s.nativeFindingsGET(w, r) {
		return
	}
	id := r.PathValue("id")
	if !validFindingAPIID(id) {
		s.nativeConsoleError(w, r, http.StatusNotFound)
		return
	}
	// A return URL is limited to this app's validated asset query, never arbitrary URLs.
	values, err := parseConsoleAssetDetailValues(r.URL.RawQuery, findingsAPIMaxRawQuery)
	if err != nil {
		s.nativeConsoleError(w, r, http.StatusBadRequest)
		return
	}
	back := "/assets"
	if raw := values.Get("assets_query"); raw != "" {
		q, err := parseConsoleAssetQuery(raw)
		if err != nil {
			s.nativeConsoleError(w, r, http.StatusBadRequest)
			return
		}
		back += "?" + consoleAssetValues(q).Encode() + "#asset-link-" + id
	}
	backQuery := values.Get("assets_query")
	values.Del("assets_query")
	query, err := parseNativeFindingsQuery(values.Encode())
	if err != nil {
		s.nativeConsoleError(w, r, http.StatusBadRequest)
		return
	}
	detail, err := s.store.GetConsoleAssetDetail(r.Context(), id, query)
	if errors.Is(err, store.ErrAssetNotFound) {
		s.nativeConsoleError(w, r, http.StatusNotFound)
		return
	}
	if err != nil {
		slog.ErrorContext(r.Context(), "Console asset detail read failed", "error", err)
		s.nativeConsoleError(w, r, http.StatusInternalServerError)
		return
	}
	// A monitoring change can leave several consecutive pages empty.
	// Keep both validated queries and reset only the finding offset.
	if detail.Findings.Total > 0 && query.Offset >= detail.Findings.Total {
		values.Set("offset", "0")
		if backQuery != "" {
			values.Set("assets_query", backQuery)
		}
		w.Header().Set("Cache-Control", "no-store")
		http.Redirect(w, r, "/assets/"+id+"?"+values.Encode(), http.StatusSeeOther)
		return
	}
	data := nativeAssetPage{Title: "Asset 詳細", Detail: detail, Query: query, Rows: nativeFindingRows(detail.Findings), BackURL: back}
	if err := s.applyDeploymentRows(r, data.Rows, ""); err != nil {
		s.nativeFindingReadError(w, r, "asset_context", err)
		return
	}
	for i := range data.Rows {
		row := &data.Rows[i]
		if row.Source == "dependabot" && row.AssetNativeID != "" {
			number, ok := strings.CutPrefix(row.SourceFindingID, row.AssetNativeID+":")
			if n, err := strconv.Atoi(number); ok && err == nil && n > 0 && strconv.Itoa(n) == number {
				row.SavedAlertNumber = number
			}
		}
		// Reuse the validated detail query, including pagination and asset-list context.
		target := row.Context.EditURL + "/from-asset"
		if r.URL.RawQuery != "" {
			target += "?" + r.URL.RawQuery
		}
		row.Context.EditURL = target
	}
	query.AssetID = id
	data.FindingsURL = "/findings?" + nativeFindingQueryValues(query).Encode()
	paging := nativeFindingQueryValues(query)
	paging.Del("asset_id")
	if backQuery != "" {
		paging.Set("assets_query", backQuery)
	}
	if len(data.Rows) > 0 {
		const anchor = "asset-finding-first"
		data.PreviousURL, data.NextURL = nativeFindingPagination("/assets/"+id, paging, detail.Findings.Total, query.Limit, query.Offset)
		// Chromium may restore a saved scroll position but still focus the URL
		// fragment on a history traversal. Only offer the target for activated
		// navigations when the browser sends Fetch Metadata.
		passive := r.Header.Get("Sec-Fetch-Mode") == "navigate" && r.Header.Get("Sec-Fetch-User") != "?1"
		if !passive && (data.PreviousURL != "" || data.NextURL != "") {
			data.Rows[0].AssetPageAnchor = anchor
		}
		if data.PreviousURL != "" {
			data.PreviousURL += "#" + anchor
			data.PreviousRange = assetPageRange(max(0, query.Offset-query.Limit), query.Limit, detail.Findings.Total)
		}
		if data.NextURL != "" {
			data.NextURL += "#" + anchor
			data.NextRange = assetPageRange(query.Offset+query.Limit, query.Limit, detail.Findings.Total)
		}
	}
	s.renderNativeFindings(w, r, http.StatusOK, "asset_detail.html", data)
}

var errInvalidEvaluationTime = errors.New("invalid evaluation time")

func parseConsoleIntegrationQuery(raw string) (store.ConnectorStatusQuery, bool, error) {
	values, err := parseFindingsAPIValues(raw, "source", "scope", "as_of", "limit", "offset")
	if err != nil {
		return store.ConnectorStatusQuery{}, false, err
	}
	limit, offset, err := findingsAPIPagination(values)
	if err != nil {
		return store.ConnectorStatusQuery{}, false, err
	}
	query := store.ConnectorStatusQuery{Source: values.Get("source"), Scope: values.Get("scope"), Limit: limit, Offset: offset}
	if (query.Source != "" && !store.IsConnectorStatusSource(query.Source)) || (query.Scope != "" && (strings.TrimSpace(query.Scope) != query.Scope || !validFindingsAPIText(query.Scope, 256) || strings.ContainsFunc(query.Scope, func(r rune) bool { return unicode.Is(unicode.Cf, r) }))) {
		return query, false, fmt.Errorf("invalid collection filter")
	}
	rawTime := values.Get("as_of")
	if rawTime == "" {
		if len(values) > 0 {
			return query, false, fmt.Errorf("explicit evaluation time required")
		}
		return query, false, nil
	}
	at, err := time.Parse(time.RFC3339Nano, rawTime)
	if err != nil || !findingPreviewTime.MatchString(rawTime) || at.IsZero() || at.Year() < 1 || at.Year() > 9999 || at.UTC().Year() < 1 || at.UTC().Year() > 9999 {
		return query, false, errInvalidEvaluationTime
	}
	if rawTime[len(rawTime)-1] != 'Z' {
		zone := rawTime[len(rawTime)-6:]
		if zone[1:3] > "23" || zone[4:6] > "59" {
			return query, false, errInvalidEvaluationTime
		}
	}
	query.AsOf = at.UTC()
	return query, true, nil
}
func consoleIntegrationValues(query store.ConnectorStatusQuery) url.Values {
	values := url.Values{"as_of": {query.AsOf.Format(time.RFC3339Nano)}, "limit": {strconv.Itoa(query.Limit)}, "offset": {strconv.Itoa(query.Offset)}}
	if query.Source != "" {
		values.Set("source", query.Source)
	}
	if query.Scope != "" {
		values.Set("scope", query.Scope)
	}
	return values
}
func (s *Server) handleNativeIntegrations(w http.ResponseWriter, r *http.Request) {
	if !s.nativeFindingsGET(w, r) {
		return
	}
	query, evaluate, err := parseConsoleIntegrationQuery(r.URL.RawQuery)
	data := nativeIntegrationsPage{Title: "Recorded Integrations", Query: query, HasEvaluation: evaluate}
	if err != nil {
		if errors.Is(err, errInvalidEvaluationTime) {
			input := r.URL.Query().Get("as_of")
			if validFindingsAPIText(input, 35) && !strings.ContainsFunc(input, func(r rune) bool { return unicode.Is(unicode.Cf, r) }) {
				data.InvalidAsOf = input
				s.renderNativeFindings(w, r, http.StatusBadRequest, "integrations.html", data)
				return
			}
		}
		s.nativeConsoleError(w, r, http.StatusBadRequest)
		return
	}
	if evaluate {
		data.Page, err = s.store.QueryConnectorStatusPage(r.Context(), query)
		if err == nil && query.Source == "" && query.Scope == "" {
			data.AWS, err = s.store.QueryAWSCollectionStatus(r.Context(), query.AsOf)
		}
		if err != nil {
			slog.ErrorContext(r.Context(), "Recorded integrations read failed", "error", err)
			s.nativeConsoleError(w, r, http.StatusInternalServerError)
			return
		}
		data.APIURL = "/api/v1/connectors/status?" + consoleIntegrationValues(query).Encode()
		data.PreviousURL, data.NextURL = nativeFindingPagination("/integrations", consoleIntegrationValues(query), data.Page.Total, query.Limit, query.Offset)
	}
	s.renderNativeFindings(w, r, http.StatusOK, "integrations.html", data)
}

func consoleTemplateFuncs(page string) template.FuncMap {
	funcs := template.FuncMap{}
	for key, value := range templateFuncs {
		funcs[key] = value
	}
	current := map[string]string{"dashboard.html": "/", "detail.html": "/", "logs.html": "/logs", "settings.html": "/settings", "connectivity.html": "/settings", "vulnerability_report.html": "/reports/vulnerabilities", "findings.html": "/findings", "finding_detail.html": "/findings", "security_overview.html": "/security", "assets.html": "/assets", "asset_detail.html": "/assets", "integrations.html": "/integrations", "configured_coverage.html": "/integrations", "saved_findings.html": "/findings", "finding_actions.html": "/findings", "finding_context.html": "/findings", "finding_preview.html": "/findings", "ai_settings.html": "/settings"}[page]
	if page == "feedback.html" {
		current = "/settings"
	}
	if page == "security_trends.html" || page == "today.html" {
		current = "/security"
	}
	if page == "connector_inventory.html" {
		current = "/integrations"
		funcs["inventoryRate"] = inventoryRate
		funcs["inventoryLabel"] = inventoryLabel
	}
	funcs["consoleNavCurrent"] = func(path string) bool { return path == current }
	funcs["consoleAssetURL"] = func(id string, query store.ConsoleAssetQuery) string {
		return consoleAssetDetailURL(id, consoleAssetValues(query), query.Source)
	}
	return funcs
}
