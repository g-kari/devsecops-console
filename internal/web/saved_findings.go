package web

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/model"
	"github.com/g-kari/dependabot-alert-notice/internal/store"
	"github.com/g-kari/dependabot-alert-notice/internal/webauth"
)

const savedSearchHeader = "X-Finding-Search"

func (s *Server) registerSavedFindings(mux *http.ServeMux) {
	mux.HandleFunc("GET /findings/saved", s.handleSavedFindings)
	mux.HandleFunc("GET /findings/saved/results", s.handleSavedResults)
	mux.HandleFunc("GET /findings/saved.js", serveSavedScript)
}

func serveSavedScript(w http.ResponseWriter, r *http.Request) {
	script, err := templateFS.ReadFile("static/saved_findings.js")
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if r.Method == http.MethodGet {
		if _, err := w.Write(script); err != nil {
			slog.ErrorContext(r.Context(), "Write search script", "error", err)
		}
	}
}

// Use the live task labels, never infer priority or assignment from severity.
func savedTasks() []string {
	active := model.SourceStatusActive
	var tasks []string
	for _, example := range []model.Finding{
		{SourceStatus: active, Category: "vulnerability", PackageName: "p", FixedVersion: "1"},
		{SourceStatus: active, Category: "vulnerability", PackageName: "p"},
		{SourceStatus: active},
		{SourceStatus: active, TriageStatus: model.TriageStatusClosed},
		{SourceStatus: model.SourceStatusResolved},
		{SourceStatus: model.SourceStatusSuppressed},
		{SourceStatus: model.SourceStatusUnknown},
	} {
		tasks = append(tasks, findingNextStep(example).Task)
	}
	return tasks
}

func (s *Server) handleSavedFindings(w http.ResponseWriter, r *http.Request) {
	if r.URL.RawQuery != "" {
		s.nativeFindingsError(w, r, http.StatusBadRequest)
		return
	}
	data := struct {
		Title        string
		Tasks        []string
		PrivateNames []string
		Sources      []string
		Environments []string
	}{Title: "保存検索", Tasks: savedTasks()}
	if _, ok := privateAccess(r, webauth.Read); ok {
		data.PrivateNames = privateSearchNames
		data.Sources = privateSources
		data.Environments = privateEnvironments
	}
	s.renderNativeFindings(w, r, http.StatusOK, "saved_findings.html", data)
}

type savedSearch struct {
	findingListState
	filters store.SavedFilters
}

// Only accept search terms, not copied URLs, structured payloads or credentials.
var unsafeSavedTerm = regexp.MustCompile(`(?i)(://|[{}<>=?]|bearer\s|-----BEGIN|(?:password|secret|token|authorization|api[_-]?key)\s*:|gh[pousr]_|github_pat_|lin_api_|xox[baprs]-|sk-[a-z0-9_-]{15,})`)

func parseSavedSearch(r *http.Request) (savedSearch, error) {
	headers := r.Header.Values(savedSearchHeader)
	if r.URL.RawQuery != "" || len(headers) != 1 || headers[0] == "" {
		return savedSearch{}, errors.New("invalid search request")
	}
	_, private := privateAccess(r, webauth.Read)
	return parseSavedFilters(headers[0], private)
}

func parseSavedFilters(raw string, private bool) (savedSearch, error) {
	allowed := []string{"q", "task", "environment", "view", "severity", "source", "source_status", "asset_id", "cve", "limit", "offset"}
	if private {
		allowed = append(allowed, "priority", "assignment")
	}
	values, err := parseFindingsAPIValues(raw, allowed...)
	if err != nil {
		return savedSearch{}, err
	}
	task := values.Get("task")
	filters := store.SavedFilters{
		Task:        store.SavedTask(slices.Index(savedTasks(), task) + 1),
		Environment: values.Get("environment"), Priority: values.Get("priority"), Assignment: values.Get("assignment"),
	}
	if (task != "" && filters.Task == store.AllTasks) || !filters.Valid() {
		return savedSearch{}, errors.New("invalid search refinement")
	}
	for _, name := range []string{"q", "environment", "source", "asset_id"} {
		if unsafeSavedTerm.MatchString(values.Get(name)) {
			return savedSearch{}, errors.New("unsupported search input")
		}
	}
	values.Del("task")
	values.Del("environment")
	values.Del("priority")
	values.Del("assignment")
	state, err := parseFindingList(values.Encode())
	if err != nil {
		return savedSearch{}, err
	}
	return savedSearch{findingListState: state, filters: filters}, nil
}

func (s *Server) handleSavedResults(w http.ResponseWriter, r *http.Request) {
	search, err := parseSavedSearch(r)
	if err != nil {
		s.nativeFindingsError(w, r, http.StatusBadRequest)
		return
	}
	s.renderSavedResults(w, r, search)
}

func (s *Server) renderSavedResults(w http.ResponseWriter, r *http.Request, search savedSearch) {
	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()
	at := s.consoleTime()
	auth, protected := r.Context().Value(webRequestKey{}).(webRequest)
	if protected {
		at = auth.at.UTC()
	}
	if search.View == "focus" {
		search.Limit = 1
	}
	page, err := s.store.QuerySavedFindingsAt(ctx, search.FindingQuery, search.filters, at)
	if err != nil {
		s.nativeFindingReadError(w, r, "saved_search", err)
		return
	}
	data := nativeFindingsPage{Title: "検索結果", Page: page, Rows: nativeFindingRows(page), Query: search.findingListState}
	if err := s.applyDeploymentRows(r, data.Rows, ""); err != nil {
		s.nativeFindingReadError(w, r, "saved_context", err)
		return
	}
	for i := range data.Rows {
		row := &data.Rows[i]
		switch row.Source {
		case "dependabot", "github_code_scanning", "github_secret_scanning":
			// GitHub alert IDs are repository:number. The repository is already in the link name.
			if number, ok := strings.CutPrefix(row.SourceFindingID, row.AssetNativeID+":"); ok {
				row.SavedAlertNumber = number
			}
		}
	}
	data.Groups = groupFindingRows(data.Rows, search.View)
	if len(page.Items) > 0 {
		data.First, data.Last = page.Offset+1, page.Offset+len(page.Items)
	}
	if protected {
		if _, err := auth.checkChange(r, "console"); err != nil {
			webChangeError(w, err)
			return
		}
		if auth.gate.searches != nil {
			auth.setSearchContext(w)
		}
	}
	w.Header().Set("Vary", savedSearchHeader)
	s.renderNativeFindings(w, r, http.StatusOK, "saved_results.html", struct {
		nativeFindingsPage
		Checked  string
		Filters  store.SavedFilters
		Previous int
		Next     int
	}{
		nativeFindingsPage: data,
		Checked:            at.Format(time.RFC3339Nano),
		Filters:            search.filters,
		Previous:           max(0, page.Offset-page.Limit),
		Next:               page.Offset + page.Limit,
	})
}
