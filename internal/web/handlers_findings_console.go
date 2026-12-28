package web

import (
	"bytes"
	"errors"
	"fmt"
	"html/template"
	"log/slog"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/evaluator"
	"github.com/g-kari/dependabot-alert-notice/internal/model"
	"github.com/g-kari/dependabot-alert-notice/internal/store"
)

type nativeFindingSignal struct {
	Name      string
	Value     string
	Freshness string
	Evidence  *model.SecurityEnrichmentEvidence
}

type nativeFindingRow struct {
	store.FindingView
	AssetPageAnchor  string
	SavedAlertNumber string
	QueueAlertNumber string
	QueueReturnURL   string

	Provenance  *findingProvenance
	Context     deploymentView
	DigestAsset bool
	InQueue     bool
	Selected    bool
	DetailURL   string
	Step        findingStep
	EPSS        nativeFindingSignal
	KEV         nativeFindingSignal
}

// SavedSourceLabel identifies the alert visually in saved results.
func (row nativeFindingRow) SavedSourceLabel() string {
	switch row.Source {
	case "trivy":
		if row.AssetType != "" {
			return row.Source + " · " + row.AssetType
		}
	case "dependabot", "github_code_scanning", "github_secret_scanning":
		// GitHub source IDs use repository:number. Only display a positive alert number.
		if suffix, ok := strings.CutPrefix(row.SourceFindingID, row.AssetNativeID+":"); ok {
			if n, err := strconv.ParseUint(suffix, 10, 64); err == nil && n > 0 {
				return row.Source + " #" + suffix
			}
		}
	}
	return row.Source
}

type nativeSourceCount struct {
	Name  string
	Count int
}

type nativeFindingsPage struct {
	Title        string
	Query        findingListState
	SwitchFields url.Values
	Groups       []findingGroup
	Page         store.FindingPage
	Rows         []nativeFindingRow
	Sources      []nativeSourceCount
	Active       int
	Resolved     int
	First        int
	Last         int
	PreviousURL  string
	NextURL      string
	APIURL       string
	StatusURL    string
}

// SetResolutionProofs supplies optional offline records before server startup.
func (s *Server) SetResolutionProofs(set *store.ProofSet) { s.proofs = set }

type nativeFindingDetailPage struct {
	Proof          *store.ResolutionProof
	Review         *findingReview
	Investigations []store.InvestigationSummary
	Context        deploymentView
	HistoryOnly    bool
	Protected      bool
	AISettingsURL  string

	Linear      []store.LinearLink
	Queue       *nativeFindingsPage
	PrevItem    string
	NextItem    string
	Position    int
	Title       string
	Detail      store.FindingDetail
	BackURL     string
	Step        findingStep
	EPSS        nativeFindingSignal
	KEV         nativeFindingSignal
	Related     store.RelatedFindingPage
	Anchor      *findingProvenance
	Rows        []nativeFindingRow
	PreviousURL string
	NextURL     string
	RelatedURL  string
}

// registerFindingsConsole uses the same listener and access boundary as the
// legacy UI. It exposes no ingestion, triage or approval operation.
func (s *Server) registerFindingsConsole(mux *http.ServeMux) {
	mux.HandleFunc("GET /findings", s.handleNativeFindings)
	mux.HandleFunc("GET /findings/actions", s.handleFindingActions)
	s.registerSavedFindings(mux)
	mux.HandleFunc("GET /findings/{id}", s.handleNativeFindingDetail)
	mux.HandleFunc("GET /findings/{id}/priority-preview", s.handleNativeFindingPreview)
	mux.HandleFunc("GET /findings/{id}/linear/{team}", s.openLinearIssue)
	mux.HandleFunc("GET /findings/", func(w http.ResponseWriter, r *http.Request) {
		s.nativeFindingsError(w, r, http.StatusNotFound)
	})
}

func nativeFindingsHeaders(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
}

func (s *Server) nativeFindingsGET(w http.ResponseWriter, r *http.Request) bool {
	nativeFindingsHeaders(w)
	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		return true
	}
	w.Header().Set("Allow", "GET, HEAD")
	s.nativeFindingsError(w, r, http.StatusMethodNotAllowed)
	return false
}

func (s *Server) nativeFindingsError(w http.ResponseWriter, r *http.Request, status int) {
	message := "読み込みに失敗しました。時間をおいて再度お試しください。"
	switch status {
	case http.StatusBadRequest:
		message = "検索条件またはページ指定が無効です。条件をリセットしてやり直してください。"
	case http.StatusNotFound:
		message = "指定された Finding は見つかりません。ID または一覧を確認してください。"
	case http.StatusMethodNotAllowed:
		message = "この画面は読み取り専用です。GET または HEAD でアクセスしてください。"
	}
	s.renderNativeFindings(w, r, status, "findings_error.html", struct {
		Title   string
		Message string
		Status  int
	}{"Findings を確認できません", message, status})
}

// parseNativeFindingsQuery accepts blank optional fields from a standard GET
// form but delegates all actual validation and bounds to the API contract.
func parseNativeFindingsQuery(raw string) (store.FindingQuery, error) {
	values, err := parseFindingsAPIValues(raw, "q", "source", "severity", "source_status", "asset_id", "cve", "limit", "offset")
	if err != nil {
		return store.FindingQuery{}, err
	}
	for _, key := range []string{"q", "source", "severity", "source_status", "asset_id", "cve"} {
		if values.Get(key) == "" {
			values.Del(key)
		}
	}
	return parseFindingsAPIQuery(values.Encode())
}

func nativeFindingQueryValues(query store.FindingQuery) url.Values {
	values := url.Values{"limit": {strconv.Itoa(query.Limit)}, "offset": {strconv.Itoa(query.Offset)}}
	for key, value := range map[string]string{
		"q": query.Search, "source": query.Source, "severity": query.Severity,
		"source_status": query.SourceStatus, "asset_id": query.AssetID, "cve": query.CVEID,
	} {
		if value != "" {
			values.Set(key, value)
		}
	}
	return values
}

func nativeFindingPagination(path string, values url.Values, total, limit, offset int) (string, string) {
	previous, next := "", ""
	if offset > 0 {
		values.Set("offset", strconv.Itoa(max(0, offset-limit)))
		previous = path + "?" + values.Encode()
	}
	if offset+limit < total && offset+limit <= findingsAPIMaxOffset {
		values.Set("offset", strconv.Itoa(offset+limit))
		next = path + "?" + values.Encode()
	}
	return previous, next
}

func (s *Server) handleNativeFindings(w http.ResponseWriter, r *http.Request) {
	if !s.nativeFindingsGET(w, r) {
		return
	}
	state, err := parseFindingList(r.URL.RawQuery)
	if err != nil {
		s.nativeFindingsError(w, r, http.StatusBadRequest)
		return
	}
	data, err := s.findingQueue(r, state, "")
	if err != nil {
		s.nativeFindingReadError(w, r, "query_findings", err)
		return
	}
	s.renderNativeFindings(w, r, http.StatusOK, "findings.html", data)
}

// The left column uses exactly the same bounded query as the standalone list.
func (s *Server) findingQueue(r *http.Request, state findingListState, selected string) (*nativeFindingsPage, error) {
	query := state.FindingQuery
	if state.View == "focus" {
		query.Limit = 1
	}
	page, err := s.store.QueryFindingsPage(r.Context(), query)
	if err != nil {
		return nil, fmt.Errorf("read findings page: %w", err)
	}
	data := nativeFindingsPage{
		Title: "対応一覧 | Findings", Query: state, Page: page, Rows: nativeFindingRows(page),
		SwitchFields: nativeFindingQueryValues(state.FindingQuery),
	}
	list := state.values().Encode()
	attachFindingList(data.Rows, list)
	for i := range data.Rows {
		row := &data.Rows[i]
		row.InQueue = true
		row.Selected = row.ID == selected
		if row.Selected && (state.View == "list" || state.View == "cve") {
			row.QueueReturnURL = "/findings?" + list
		}
		if (state.View == "list" || state.View == "cve") && row.Source == "dependabot" && row.AssetNativeID != "" {
			number, ok := strings.CutPrefix(row.SourceFindingID, row.AssetNativeID+":")
			if n, err := strconv.Atoi(number); ok && err == nil && n > 0 && strconv.Itoa(n) == number {
				row.QueueAlertNumber = number
			}
		}
	}
	if err := s.applyDeploymentRows(r, data.Rows, list); err != nil {
		return nil, err
	}
	data.Groups = groupFindingRows(data.Rows, state.View)
	// Switching source status starts at the first page and preserves the view and all other filters.
	statusQuery := state.values()
	statusQuery.Set("offset", "0")
	if state.SourceStatus == "" {
		statusQuery.Set("source_status", string(model.SourceStatusActive))
	} else {
		statusQuery.Del("source_status")
	}
	data.StatusURL = "/findings?" + statusQuery.Encode()
	data.APIURL = "/api/v1/findings?" + nativeFindingQueryValues(query).Encode()
	data.PreviousURL, data.NextURL = nativeFindingPagination("/findings", state.values(), page.Total, page.Limit, page.Offset)
	if len(page.Items) > 0 {
		data.First, data.Last = page.Offset+1, page.Offset+len(page.Items)
	}
	counts := map[string]int{}
	for _, item := range page.Items {
		source := item.Source
		if source == "" {
			source = "unknown"
		}
		counts[source]++
		if item.SourceStatus == model.SourceStatusActive {
			data.Active++
		}
		if item.SourceStatus == model.SourceStatusResolved {
			data.Resolved++
		}
	}
	for name, count := range counts {
		data.Sources = append(data.Sources, nativeSourceCount{name, count})
	}
	sort.Slice(data.Sources, func(i, j int) bool { return data.Sources[i].Name < data.Sources[j].Name })
	return &data, nil
}

// Follow the displayed groups, not the original ungrouped database order.
func (p *nativeFindingDetailPage) setNeighbors() {
	var previous string
	var position int
	visit := func(rows []nativeFindingRow) {
		for _, row := range rows {
			position++
			if row.Selected {
				p.Position = position
				p.PrevItem = previous
			} else if p.Position != 0 && position == p.Position+1 {
				p.NextItem = row.DetailURL
			}
			previous = row.DetailURL
		}
	}
	if len(p.Queue.Groups) == 0 {
		visit(p.Queue.Rows)
	}
	for _, group := range p.Queue.Groups {
		visit(group.Rows)
	}
}

func (s *Server) handleNativeFindingDetail(w http.ResponseWriter, r *http.Request) {
	if !s.nativeFindingsGET(w, r) {
		return
	}
	id := r.PathValue("id")
	if !validFindingAPIID(id) {
		s.nativeFindingsError(w, r, http.StatusNotFound)
		return
	}
	values, err := parseFindingsAPIValues(r.URL.RawQuery, "limit", "offset", "list")
	if err != nil {
		s.nativeFindingsError(w, r, http.StatusBadRequest)
		return
	}
	// The return context is a validated list query, never an arbitrary URL.
	back, list := "/findings", ""
	var state findingListState
	if values.Has("list") {
		state, err = parseFindingList(values.Get("list"))
		if err != nil {
			s.nativeFindingsError(w, r, http.StatusBadRequest)
			return
		}
		list = state.values().Encode()
		back += "?" + list
		values.Del("list")
	}
	if !values.Has("limit") {
		values.Set("limit", "20")
	}
	limit, offset, err := findingsAPIPagination(values)
	if err != nil {
		s.nativeFindingsError(w, r, http.StatusBadRequest)
		return
	}
	at := s.consoleTime()
	work, err := s.store.GetFindingWorkDetail(r.Context(), id, limit, offset, at)
	if err != nil {
		s.nativeFindingReadError(w, r, "get_finding", err)
		return
	}
	detail, related := work.Detail, work.Related
	epss, kev := nativeFindingSignals(detail.Enrichment)
	data := nativeFindingDetailPage{
		Title: "Finding 詳細", Detail: detail, EPSS: epss, KEV: kev, Related: related,
		Rows: nativeFindingRows(related.FindingPage), BackURL: back, Step: findingNextStep(detail.Finding.Finding),
	}
	data.setProvenance(work, at)
	contexts, err := s.store.FindingContexts(r.Context(), []string{id})
	if err != nil {
		s.nativeFindingReadError(w, r, "finding_context", err)
		return
	}
	data.HistoryOnly = detail.OutsideMonitoring(r.Context())
	_, data.Protected = r.Context().Value(webRequestKey{}).(webRequest)
	if !data.HistoryOnly && localAISettingsRequest(r) && detail.Finding.Source == "trivy" {
		proof := s.proofs.Resolve(work.Evidence[id], at)
		data.Proof = &proof
	}
	data.Review = s.savedFindingReview(r, detail)
	data.AISettingsURL = "/settings#ai-setup"
	if localAISettingsRequest(r) {
		data.AISettingsURL = "/settings/ai"
	}
	data.Context = newDeploymentView(id, detail.Asset.Environment, contexts[id], list, "decision")
	data.Step = data.Step.withDeployment(data.Context)
	if err := s.applyDeploymentRows(r, data.Rows, list); err != nil {
		s.nativeFindingReadError(w, r, "related_context", err)
		return
	}
	data.Investigations, err = s.store.FindingInvestigations(r.Context(), id, at)
	if err != nil {
		s.nativeFindingReadError(w, r, "investigations", err)
		return
	}
	data.Linear, err = s.store.LinearLinks(r.Context(), id)
	if err != nil {
		s.nativeFindingReadError(w, r, "linear_links", err)
		return
	}
	data.RelatedURL = "/api/v1/findings/" + id + "/related?" + values.Encode()
	if list != "" && !data.HistoryOnly {
		data.Queue, err = s.findingQueue(r, state, id)
		if err != nil {
			s.nativeFindingReadError(w, r, "query_findings", err)
			return
		}
		data.setNeighbors()
	}
	if list != "" {
		values.Set("list", list)
		attachFindingList(data.Rows, list)
	}
	data.PreviousURL, data.NextURL = nativeFindingPagination("/findings/"+id, values, related.Total, limit, offset)
	if data.PreviousURL != "" {
		data.PreviousURL += "#related"
	}
	if data.NextURL != "" {
		data.NextURL += "#related"
	}
	s.renderNativeFindings(w, r, http.StatusOK, "finding_detail.html", data)
}

type findingReview struct {
	AlertID    int
	Status     string
	Evaluation *model.Evaluation
}

func (s *Server) savedFindingReview(r *http.Request, detail store.FindingDetail) *findingReview {
	record, err := s.store.FindingReview(r.Context(), detail)
	if err != nil {
		slog.WarnContext(r.Context(), "Saved review unavailable", "error", err)
		return &findingReview{Status: "保存済みの評価を読み込めませんでした。"}
	}
	if record == nil {
		return nil
	}
	review := &findingReview{AlertID: record.Alert.ID}
	switch {
	case record.EvalStatus == model.EvalStatusEvaluating:
		review.Status = "評価中です。完了後に再読み込みしてください。"
	case record.EvalStatus == model.EvalStatusFailed:
		review.Status = "評価に失敗しました。評価先と実行環境を確認してください。"
	case record.Evaluation == nil:
		review.Status = "完了した評価はまだありません。"
	case !evaluator.MatchesSavedInput(record.Alert, record.Evaluation.Provenance):
		review.Status = "現在の入力との一致を確認できない過去の評価です。元のアラートで確認してください。"
	default:
		review.Evaluation = record.Evaluation
	}
	return review
}

func (s *Server) nativeFindingReadError(w http.ResponseWriter, r *http.Request, operation string, err error) {
	if errors.Is(err, store.ErrFindingNotFound) {
		s.nativeFindingsError(w, r, http.StatusNotFound)
		return
	}
	slog.ErrorContext(r.Context(), "Native Finding read failed", "operation", operation, "error", err)
	s.nativeFindingsError(w, r, http.StatusInternalServerError)
}

func nativeFindingRows(page store.FindingPage) []nativeFindingRow {
	rows := make([]nativeFindingRow, 0, len(page.Items))
	for _, item := range page.Items {
		enrichment := page.Enrichments[item.ID]
		epss, kev := nativeFindingSignals(&enrichment)
		rows = append(rows, nativeFindingRow{
			FindingView: item, EPSS: epss, KEV: kev,
			DigestAsset: strings.HasPrefix(item.AssetNativeID, "sha256:"),
			DetailURL:   "/findings/" + url.PathEscape(item.ID), Step: findingNextStep(item.Finding),
		})
	}
	return rows
}

func nativeFindingSignals(enrichment *model.FindingEnrichment) (nativeFindingSignal, nativeFindingSignal) {
	epss := nativeFindingSignal{Name: "EPSS", Value: "不明", Freshness: "証拠なし"}
	kev := nativeFindingSignal{Name: "KEV", Value: "不明", Freshness: "証拠なし"}
	if enrichment == nil {
		return epss, kev
	}
	if evidence := enrichment.EPSS; evidence != nil {
		epss.Evidence, epss.Freshness = evidence, nativeFindingFreshness(evidence)
		if evidence.EPSS != nil {
			epss.Value = fmt.Sprintf("%.6g%%", *evidence.EPSS*100)
		}
	}
	if evidence := enrichment.KEV; evidence != nil {
		kev.Evidence, kev.Freshness = evidence, nativeFindingFreshness(evidence)
		if evidence.KEV {
			kev.Value = "掲載あり"
		}
	}
	return epss, kev
}

func nativeFindingFreshness(evidence *model.SecurityEnrichmentEvidence) string {
	if evidence.Fresh {
		return "Fresh"
	}
	return "Stale / 時点外"
}

func nativeFindingTime(at time.Time) string {
	if at.IsZero() {
		return "不明"
	}
	return at.UTC().Format(time.RFC3339Nano)
}

func nativeFindingSeverityClass(severity model.Severity) string {
	switch severity {
	case model.SeverityCritical:
		return "badge-critical"
	case model.SeverityHigh:
		return "badge-high"
	case model.SeverityMedium:
		return "badge-medium"
	case model.SeverityLow:
		return "badge-low"
	default:
		return "badge-pending"
	}
}

// Buffer before writing headers so a template failure never returns partial HTML
// with a successful status. All evidence remains html/template-escaped text.
func (s *Server) renderNativeFindings(w http.ResponseWriter, r *http.Request, status int, page string, data any) {
	nativeFindingsHeaders(w)
	funcs := pageTemplateFuncs(page, r)
	nativeFuncs := map[string]any{
		"findingTime": nativeFindingTime, "findingSeverityClass": nativeFindingSeverityClass,
		"eventPosition": func(index int) int { return index + 1 },
		"overviewAlertNumber": func(row store.FindingView) string {
			if row.Source != "dependabot" || row.AssetNativeID == "" {
				return ""
			}
			suffix, ok := strings.CutPrefix(row.SourceFindingID, row.AssetNativeID+":")
			if n, err := strconv.Atoi(suffix); ok && err == nil && n > 0 && strconv.Itoa(n) == suffix {
				return suffix
			}
			return ""
		},
		"findingOrUnknown": func(value string) string {
			if value == "" {
				return "不明"
			}
			return value
		},
	}
	for key, value := range nativeFuncs {
		funcs[key] = value
	}
	files := []string{"templates/layout.html", "templates/findings_shell.html", "templates/" + page}
	if page == "findings.html" || page == "finding_detail.html" {
		files = append(files, "templates/finding_queue.html")
	}
	if page == "finding_detail.html" {
		files = append(files, "templates/finding_columns.html", "templates/finding_investigations.html")
	}
	tmpl, err := template.New("").Funcs(funcs).ParseFS(templateFS, files...)
	var body bytes.Buffer
	if err == nil {
		err = tmpl.ExecuteTemplate(&body, "layout", data)
	}
	if err != nil {
		slog.ErrorContext(r.Context(), "Native Findings render failed", "page", page, "error", err)
		http.Error(w, "Findings page unavailable", http.StatusInternalServerError)
		return
	}
	w.WriteHeader(status)
	if r.Method != http.MethodHead {
		if _, err := w.Write(body.Bytes()); err != nil {
			slog.ErrorContext(r.Context(), "Native Findings response failed", "page", page, "error", err)
		}
	}
}
