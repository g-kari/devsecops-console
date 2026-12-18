package web

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"

	"github.com/g-kari/dependabot-alert-notice/internal/findingpreview"
)

type findingPreviewPage struct {
	Title      string
	ID         string
	AsOf       string
	APIURL     string
	Message    string
	Result     *findingpreview.Result
	Snapshot   string
	Digest     string
	Axes       []comparisonAxis
	Comparison *findingComparison
}

// Capture the existing endpoint in process. The endpoint owns the strict
// as_of parser and produces both the baseline and its exact replay input in
// one read. Hypotheses are applied only to this same input, never to the DB.
type previewPageResponse struct {
	bytes.Buffer
	header http.Header
	status int
}

func (p *previewPageResponse) Header() http.Header { return p.header }

func (p *previewPageResponse) WriteHeader(status int) { p.status = status }

func (s *Server) handleNativeFindingPreview(w http.ResponseWriter, r *http.Request) {
	if !s.nativeFindingsGET(w, r) {
		return
	}
	id := r.PathValue("id")
	if !validFindingAPIID(id) {
		s.nativeFindingsError(w, r, http.StatusNotFound)
		return
	}
	page := findingPreviewPage{Title: "優先度の試算", ID: id}
	// A plain link opens only the form. Never default as_of to the wall clock.
	if r.URL.RawQuery == "" {
		s.renderNativeFindings(w, r, http.StatusOK, "finding_preview.html", page)
		return
	}
	fields := []string{"as_of", "compare", "finding_id", "asset_id", "cve",
		"exposure", "criticality", "applicability", "reachability", "observed_at", "expires_at"}
	query, err := parseFindingsAPIValues(r.URL.RawQuery, fields...)
	if err != nil || !query.Has("as_of") || (len(query) != 1 && len(query) != len(fields)) {
		page.Message = "評価日時と比較条件を確認してください。"
		s.renderNativeFindings(w, r, http.StatusBadRequest, "finding_preview.html", page)
		return
	}
	baseRequest := r.Clone(r.Context())
	baseRequest.URL.RawQuery = url.Values{"as_of": {query.Get("as_of")}}.Encode()
	response := &previewPageResponse{header: make(http.Header), status: http.StatusOK}
	s.handleFindingPriorityPreview(response, baseRequest)
	switch response.status {
	case http.StatusBadRequest:
		page.Message = "評価日時をタイムゾーン付きで1つ指定してください。"
	case http.StatusUnprocessableEntity:
		page.Message = "この日時では記録を評価できません。証拠の観測日時と入力内容を確認してください。"
	case http.StatusOK:
		var output findingPreviewResponse
		if err := json.Unmarshal(response.Bytes(), &output); err != nil ||
			output.SchemaVersion != findingPreviewAPIVersion || output.Result.FindingID != id ||
			!output.Result.PreviewOnly || len(output.InputSnapshot) == 0 {
			s.nativeFindingsError(w, r, http.StatusInternalServerError)
			return
		}
		page.AsOf = query.Get("as_of")
		page.APIURL = "/api/v1/findings/" + id + "/priority-preview?" + baseRequest.URL.RawQuery
		page.Result = &output.Result
		page.Snapshot = string(output.InputSnapshot)
		page.Digest = fmt.Sprintf("%x", sha256.Sum256(output.InputSnapshot))
		page.Axes = comparisonAxes()
		if query.Has("compare") {
			response.status = page.applyComparison(query)
		}
	default:
		s.nativeFindingsError(w, r, response.status)
		return
	}
	s.renderNativeFindings(w, r, response.status, "finding_preview.html", page)
}
