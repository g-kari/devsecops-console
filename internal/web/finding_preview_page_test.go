package web

import (
	"html"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/model"
)

func TestNativePreviewUsesExactAPIReplayInput(t *testing.T) {
	srv, db := newFindingsAPITestServer(t)
	seedAPIFinding(t, db, "preview", 1, model.SeverityHigh, "open")
	id := previewFindingID(t, db)
	other := seedConsoleDependabot(t, db, "other", 2, "CVE-2026-0001")
	at := time.Date(2026, 11, 9, 0, 0, 0, 0, time.UTC)
	importAPIEnrichment(t, db, "epss", "#model_version:synthetic,score_date:2026-11-06\ncve,epss,percentile\nCVE-2026-0001,0,0\n", at.Add(-72*time.Hour), 201)
	importAPIEnrichment(t, db, "kev", `{"catalogVersion":"synthetic.1","dateReleased":"2026-11-05T00:00:00Z","count":1,"vulnerabilities":[{"cveID":"CVE-2026-0001","dateAdded":"2026-11-04","notes":"PRIVATE-IGNORED"}]}`, at.Add(-96*time.Hour), 202)
	before := nativeSnapshot(t, db)
	route := "/findings/" + id + "/priority-preview"
	form := nativeConsoleRequest(t, srv, http.MethodGet, route, http.StatusOK)
	if !strings.Contains(form, `name="as_of" value=""`) || strings.Contains(form, "input_snapshot") {
		t.Fatal("the input form must not evaluate without an explicit time")
	}
	jst := at.In(time.FixedZone("JST", 9*60*60))
	api := readPreviewResponse(t, srv, id, jst)
	target := strings.TrimPrefix(previewURL(id, jst), "/api/v1")
	body := nativeConsoleRequest(t, srv, http.MethodGet, target, http.StatusOK)
	for _, want := range []string{
		api.Result.AssetID, api.Result.FindingID, api.Result.ModelVersion, "CVE-2026-0001",
		"確率 0", "過去の掲載記録", "到達性", "業務重要度", "実際の対応期限", "情報不足",
		"申告内容", "実証済み", "preview-finding --schema base", previewURL(id, jst),
	} {
		if !strings.Contains(body, want) {
			t.Errorf("preview page missing %q", want)
		}
	}
	for _, bad := range []string{other, "example/other:2", "PRIVATE-IGNORED", "raw_ref"} {
		if strings.Contains(body, bad) {
			t.Fatal("unrelated or unprojected data on preview page")
		}
	}
	// The existing endpoint's CLI parity test covers this exact byte stream.
	_, rest, found := strings.Cut(body, `id="preview-snapshot"`)
	_, value, opened := strings.Cut(rest, ">")
	replay, _, closed := strings.Cut(value, "</textarea>")
	if !found || !opened || !closed || html.UnescapeString(replay) != string(api.InputSnapshot) {
		t.Fatal("rendered CLI input differs from the API input snapshot")
	}
	nativeConsoleRequest(t, srv, http.MethodHead, target, http.StatusOK)
	early := strings.TrimPrefix(previewURL(id, at.Add(-120*time.Hour)), "/api/v1")
	rejected := nativeConsoleRequest(t, srv, http.MethodGet, early, http.StatusUnprocessableEntity)
	if strings.Contains(rejected, "input_snapshot") || !strings.Contains(rejected, "評価できません") {
		t.Fatal("ineligible evidence must not render a result")
	}
	if nativeSnapshot(t, db) != before {
		t.Fatal("preview altered recorded state")
	}
}

func TestNativePreviewMissingUnsupportedAndInvalid(t *testing.T) {
	srv, db := newFindingsAPITestServer(t)
	id := seedConsoleDependabot(t, db, "service", 1, "CVE-2099-0001")
	other := seedConsoleDependabot(t, db, "unsupported", 2, "GHSA-example")
	route := "/findings/" + id + "/priority-preview"
	const query = "as_of=2026-11-09T00:00:00Z"
	body := nativeConsoleRequest(t, srv, http.MethodGet, route+"?"+query, http.StatusOK)
	if strings.Count(body, "不明（記録なし）") < 2 || strings.Contains(body, "確率 0") {
		t.Fatal("missing evidence must remain unknown")
	}
	body = nativeConsoleRequest(t, srv, http.MethodGet, "/findings/"+other+"/priority-preview?"+query, http.StatusOK)
	if !strings.Contains(body, "試算対象外") || strings.Contains(body, "試算範囲") {
		t.Fatal("unsupported identifiers must not receive a score")
	}
	for _, bad := range []string{"as_of=", "as_of=invalid", query + "&" + query, query + "&assessment=other", "as_of=2026-11-09T12:00:00%2B24:00"} {
		nativeConsoleRequest(t, srv, http.MethodGet, route+"?"+bad, http.StatusBadRequest)
	}
	nativeConsoleRequest(t, srv, http.MethodGet, "/findings/bad-id/priority-preview?"+query, http.StatusNotFound)
	nativeConsoleRequest(t, srv, http.MethodPost, route+"?"+query, http.StatusMethodNotAllowed)
}
