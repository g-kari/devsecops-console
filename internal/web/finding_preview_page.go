package web

import (
	"bytes"
	"encoding/json"
	"net/http"

	"github.com/g-kari/dependabot-alert-notice/internal/findingpreview"
)

type findingPreviewPage struct {
	Title    string
	ID       string
	AsOf     string
	APIURL   string
	Message  string
	Result   *findingpreview.Result
	Snapshot string
}

// Capture the existing endpoint in process. The endpoint owns the strict
// as_of parser and produces both the result and its exact replay input in one
// read. No network request, secondary lookup or model invocation is needed.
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
	response := &previewPageResponse{header: make(http.Header), status: http.StatusOK}
	s.handleFindingPriorityPreview(response, r)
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
		page.AsOf = r.URL.Query().Get("as_of")
		page.APIURL = "/api/v1/findings/" + id + "/priority-preview?" + r.URL.Query().Encode()
		page.Result = &output.Result
		page.Snapshot = string(output.InputSnapshot)
	default:
		s.nativeFindingsError(w, r, response.status)
		return
	}
	s.renderNativeFindings(w, r, response.status, "finding_preview.html", page)
}
