package web

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"regexp"
	"slices"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/model"
	"github.com/g-kari/dependabot-alert-notice/internal/store"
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
	s.renderNativeFindings(w, r, http.StatusOK, "saved_findings.html", struct {
		Title string
		Tasks []string
	}{"保存検索", savedTasks()})
}

type savedSearch struct {
	findingListState
	task        string
	environment string
}

// Only accept search terms, not copied URLs, structured payloads or credentials.
var unsafeSavedTerm = regexp.MustCompile(`(?i)(://|[{}<>=?]|bearer\s|-----BEGIN|(?:password|secret|token|authorization|api[_-]?key)\s*:|gh[pousr]_|github_pat_|lin_api_|xox[baprs]-|sk-[a-z0-9_-]{15,})`)

func parseSavedSearch(r *http.Request) (savedSearch, error) {
	headers := r.Header.Values(savedSearchHeader)
	if r.URL.RawQuery != "" || len(headers) != 1 || headers[0] == "" {
		return savedSearch{}, errors.New("invalid search request")
	}
	values, err := parseFindingsAPIValues(headers[0], "q", "task", "environment", "view", "severity", "source", "source_status", "asset_id", "cve", "limit", "offset")
	if err != nil {
		return savedSearch{}, err
	}
	task, environment := values.Get("task"), values.Get("environment")
	if (task != "" && !slices.Contains(savedTasks(), task)) || !validFindingsAPIText(environment, 256) {
		return savedSearch{}, errors.New("invalid search refinement")
	}
	for _, name := range []string{"q", "environment", "source", "asset_id"} {
		if unsafeSavedTerm.MatchString(values.Get(name)) {
			return savedSearch{}, errors.New("unsupported search input")
		}
	}
	values.Del("task")
	values.Del("environment")
	state, err := parseFindingList(values.Encode())
	if err != nil {
		return savedSearch{}, err
	}
	return savedSearch{findingListState: state, task: task, environment: environment}, nil
}

func (s *Server) handleSavedResults(w http.ResponseWriter, r *http.Request) {
	search, err := parseSavedSearch(r)
	if err != nil {
		s.nativeFindingsError(w, r, http.StatusBadRequest)
		return
	}
	task := store.SavedTask(slices.Index(savedTasks(), search.task) + 1)
	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()
	if search.View == "focus" {
		search.Limit = 1
	}
	page, err := s.store.QuerySavedFindings(ctx, search.FindingQuery, search.environment, task)
	if err != nil {
		s.nativeFindingReadError(w, r, "saved_search", err)
		return
	}
	data := nativeFindingsPage{Title: "検索結果", Page: page, Rows: nativeFindingRows(page), Query: search.findingListState}
	if err := s.applyDeploymentRows(r, data.Rows, ""); err != nil {
		s.nativeFindingReadError(w, r, "saved_context", err)
		return
	}
	data.Groups = groupFindingRows(data.Rows, search.View)
	if len(page.Items) > 0 {
		data.First, data.Last = page.Offset+1, page.Offset+len(page.Items)
	}
	w.Header().Set("Vary", savedSearchHeader)
	s.renderNativeFindings(w, r, http.StatusOK, "saved_results.html", struct {
		nativeFindingsPage
		Checked  string
		Previous int
		Next     int
	}{
		nativeFindingsPage: data,
		Checked:            time.Now().UTC().Format(time.RFC3339),
		Previous:           max(0, page.Offset-page.Limit),
		Next:               page.Offset + page.Limit,
	})
}
