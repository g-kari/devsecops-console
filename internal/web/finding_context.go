package web

import (
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/store"
)

// Names includes the observed environment and entries for this finding only.
// A sibling finding's environment is a suggestion, never a deployment fact.
type deploymentView struct {
	Names       string
	Entries     []store.FindingContext
	Suggestions []string
	EditURL     string
	VersionsURL string
	HasVersion  bool
}

func newDeploymentView(id, observed string, contexts []store.FindingContext, list, panel string) deploymentView {
	var v deploymentView
	values := url.Values{}
	if list != "" {
		values.Set("list", list)
		values.Set("panel", panel)
	}
	path := "/settings/finding-context/" + url.PathEscape(id)
	v.EditURL = path
	if len(values) > 0 {
		v.EditURL += "?" + values.Encode()
	}
	v.VersionsURL = v.EditURL
	if list != "" {
		values.Set("panel", "versions")
		v.VersionsURL = path + "?" + values.Encode()
	}
	var names []string
	if observed != "" {
		names = append(names, observed)
	}
	for _, entry := range contexts {
		if entry.Revision == 0 {
			v.Suggestions = append(v.Suggestions, entry.Environment)
			continue
		}
		v.Entries = append(v.Entries, entry)
		if entry.Environment != observed {
			names = append(names, entry.Environment)
		}
		v.HasVersion = v.HasVersion || entry.DeployedVersion != ""
	}
	if observed != "" && !slices.Contains(v.Suggestions, observed) {
		found := slices.ContainsFunc(v.Entries, func(c store.FindingContext) bool { return c.Environment == observed })
		if !found {
			v.Suggestions = append([]string{observed}, v.Suggestions...)
		}
	}
	v.Names = strings.Join(names, "・")
	return v
}

func (s *Server) applyDeploymentRows(r *http.Request, rows []nativeFindingRow, list string) error {
	ids := make([]string, len(rows))
	for i := range rows {
		ids[i] = rows[i].ID
	}
	contexts, err := s.store.FindingContexts(r.Context(), ids)
	if err != nil {
		return err
	}
	for i := range rows {
		row := &rows[i]
		panel := "decision"
		if row.InQueue && !row.Selected {
			panel = "queue"
		}
		row.Context = newDeploymentView(row.ID, row.AssetEnvironment, contexts[row.ID], list, panel)
		row.Step = row.Step.withDeployment(row.Context)
	}
	return nil
}

func deploymentBackURL(r *http.Request, id, assetID string) (string, error) {
	if strings.HasSuffix(r.URL.Path, "/from-asset") {
		values, err := parseConsoleAssetDetailValues(r.URL.RawQuery, findingsAPIMaxRawQuery)
		if err != nil || !validFindingAPIID(assetID) {
			return "", store.ErrInvalidFindingContext
		}
		if raw := values.Get("assets_query"); raw != "" {
			if _, err := parseConsoleAssetQuery(raw); err != nil {
				return "", err
			}
		}
		values.Del("assets_query")
		if _, err := parseNativeFindingsQuery(values.Encode()); err != nil {
			return "", err
		}
		back := "/assets/" + url.PathEscape(assetID)
		if r.URL.RawQuery != "" {
			back += "?" + r.URL.RawQuery
		}
		return back + "#deployment-" + id, nil
	}
	values, err := parseFindingsAPIValues(r.URL.RawQuery, "list", "panel", "queue_offset")
	if err != nil {
		return "", err
	}
	detail := "/findings/" + url.PathEscape(id)
	if len(values) == 0 {
		return detail + "#deployment", nil
	}
	if values.Get("list") == "" {
		return "", store.ErrInvalidFindingContext
	}
	if values.Has("queue_offset") && values.Get("panel") != "actions" {
		return "", store.ErrInvalidFindingContext
	}
	state, err := parseFindingList(values.Get("list"))
	if err != nil {
		return "", err
	}
	list := state.values().Encode()
	switch values.Get("panel") {
	case "actions":
		back := state.values()
		if values.Has("queue_offset") {
			_, offset, err := findingsAPIPagination(url.Values{"offset": {values.Get("queue_offset")}})
			if err != nil {
				return "", err
			}
			back.Set("queue_offset", strconv.Itoa(offset))
		}
		return "/findings/actions?" + back.Encode() + "#action-" + id, nil
	case "queue":
		return "/findings?" + list + "#row-" + id, nil
	case "decision", "versions":
		return detail + "?list=" + url.QueryEscape(list) + "#" + values.Get("panel"), nil
	default:
		return "", store.ErrInvalidFindingContext
	}
}

type findingContextPage struct {
	Title               string
	Detail              store.FindingDetail
	Context             deploymentView
	BackURL             string
	CSRF                string
	Message             string
	ConflictEnvironment string
}

func (s *Server) handleFindingContext(w http.ResponseWriter, r *http.Request) {
	nativeFindingsHeaders(w)
	w.Header().Set("Referrer-Policy", "no-referrer")
	id := r.PathValue("id")
	if !validFindingAPIID(id) {
		s.nativeFindingsError(w, r, http.StatusNotFound)
		return
	}
	if r.Method == http.MethodPost {
		r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
		if !validCSRF(w, r) {
			return
		}
	}
	detail, err := s.store.GetFindingDetail(r.Context(), id)
	if err != nil {
		s.nativeFindingReadError(w, r, "context_detail", err)
		return
	}
	if detail.OutsideMonitoring(r.Context()) {
		http.Redirect(w, r, "/findings/"+url.PathEscape(id), http.StatusSeeOther)
		return
	}
	back, err := deploymentBackURL(r, id, detail.Asset.ID)
	if err != nil {
		s.nativeFindingsError(w, r, http.StatusBadRequest)
		return
	}
	var message, conflictEnvironment string
	status := http.StatusOK
	if r.Method == http.MethodPost {
		err = s.submitFindingContext(r, id)
		switch {
		case err == nil:
			http.Redirect(w, r, back, http.StatusSeeOther)
			return
		case errors.Is(err, errWebChangeAccess), errors.Is(err, errWebChangeAudit):
			webChangeError(w, err)
			return
		case errors.Is(err, store.ErrInvalidFindingContext):
			status = http.StatusBadRequest
			message = "環境名は1〜64文字、配備版は128文字以内で入力し、公開範囲を選択してください。"
		case errors.Is(err, store.ErrFindingContextConflict):
			status = http.StatusConflict
			conflictEnvironment = strings.TrimSpace(r.PostForm.Get("environment"))
			message = "「" + conflictEnvironment + "」は登録済みか、他の画面で変更されました。保存していません。"
		default:
			s.nativeFindingReadError(w, r, "save_context", err)
			return
		}
	}
	contexts, err := s.store.FindingContexts(r.Context(), []string{id})
	if err != nil {
		s.nativeFindingReadError(w, r, "context_entries", err)
		return
	}
	data := findingContextPage{
		Title:               "環境と配備情報",
		Detail:              detail,
		BackURL:             back,
		Context:             newDeploymentView(id, detail.Asset.Environment, contexts[id], "", ""),
		CSRF:                issueCSRF(w, r),
		Message:             message,
		ConflictEnvironment: conflictEnvironment,
	}
	s.renderNativeFindings(w, r, status, "finding_context.html", data)
}

func (s *Server) submitFindingContext(r *http.Request, id string) error {
	for key, entries := range r.PostForm {
		switch key {
		case "csrf_token", "operation", "environment", "version", "exposure", "revision":
			if len(entries) != 1 {
				return store.ErrInvalidFindingContext
			}
		default:
			return store.ErrInvalidFindingContext
		}
	}
	revision, err := strconv.ParseInt(r.PostForm.Get("revision"), 10, 64)
	if err != nil {
		return store.ErrInvalidFindingContext
	}
	c := store.FindingContext{
		FindingID: id, Environment: r.PostForm.Get("environment"), Revision: revision,
		DeployedVersion: r.PostForm.Get("version"), Exposure: r.PostForm.Get("exposure"),
	}
	operation := r.PostForm.Get("operation")
	if operation != "save" && operation != "delete" {
		return store.ErrInvalidFindingContext
	}
	if auth, ok := r.Context().Value(webRequestKey{}).(webRequest); ok {
		return s.store.WriteAuditedFindingContext(r.Context(), c, operation == "delete", store.FindingContextAudit{
			DecisionID: auth.decision.id, ActorDigest: auth.decision.actor,
			Recheck: func(assetID string) (time.Time, error) { return auth.checkChange(r, "asset:"+assetID) },
		})
	}
	if operation == "delete" {
		return s.store.DeleteFindingContext(r.Context(), c)
	}
	return s.store.SaveFindingContext(r.Context(), c)
}
