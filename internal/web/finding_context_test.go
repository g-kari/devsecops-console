package web

import (
	"context"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
)

func TestDeploymentEditorFromQueueAndDecision(t *testing.T) {
	srv, db := newFindingsAPITestServer(t)
	id := seedConsoleDependabot(t, db, "portal", 1, "CVE-2099-0001")
	other := seedConsoleDependabot(t, db, "portal", 2, "CVE-2099-0002")
	before := nativeSnapshot(t, db)
	list := "limit=10&offset=0&source=dependabot&view=environment"
	queue := "/findings?" + list
	path := "/settings/finding-context/" + id
	editor := path + "?list=" + url.QueryEscape(list) + "&panel=queue"
	body := nativeConsoleRequest(t, srv, http.MethodGet, queue, http.StatusOK)
	if !strings.Contains(body, html.EscapeString(editor)) || !strings.Contains(body, "環境を入力") {
		t.Fatal("missing entry from a filtered queue")
	}
	r := findingsAPIRequest(t, srv, http.MethodGet, editor, http.StatusOK)
	if !strings.Contains(r.Body.String(), "保存して戻る") || strings.Contains(r.Body.String(), "#ZgotmplZ") {
		t.Fatal("missing editor")
	}
	resp := r.Result()
	defer func() { _ = resp.Body.Close() }()
	var cookie *http.Cookie
	for _, c := range resp.Cookies() {
		if c.Name == "csrf_token" {
			cookie = c
		}
	}
	if cookie == nil {
		t.Fatal("missing CSRF token")
	}
	post := func(target string, fields url.Values, want int) string {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, target, strings.NewReader(fields.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.AddCookie(cookie)
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		if rec.Code != want {
			t.Fatalf("editor status=%d, want %d", rec.Code, want)
		}
		return rec.Header().Get("Location")
	}
	fields := url.Values{"environment": {"本番"}, "operation": {"save"}, "revision": {"0"}}
	post(editor, fields, http.StatusForbidden)
	fields.Set("csrf_token", cookie.Value)
	post(path+"?list=invalid&panel=queue", fields, http.StatusBadRequest)
	post(path+"?return=https%3A%2F%2Fexample.invalid", fields, http.StatusBadRequest)
	if got := post(editor, fields, http.StatusSeeOther); got != queue+"#row-"+id {
		t.Fatalf("lost queue context: %q", got)
	}
	post(editor, fields, http.StatusConflict)
	data, err := db.FindingContexts(context.Background(), []string{id})
	if err != nil || len(data[id]) != 1 {
		t.Fatalf("missing manual entry: %v", err)
	}
	revision := strconv.FormatInt(data[id][0].Revision, 10)
	detail := "/findings/" + id + "?list=" + url.QueryEscape(list)
	body = nativeConsoleRequest(t, srv, http.MethodGet, detail, http.StatusOK)
	for _, want := range []string{"環境 本番", "本番（手入力）", "配備版を入力", "公開範囲を入力", "#version-" + revision, "#exposure-" + revision} {
		if !strings.Contains(body, want) {
			t.Errorf("missing field action %q", want)
		}
	}
	fields.Set("revision", revision)
	fields.Set("exposure", "public")
	fields.Set("version", "1.2<test>")
	if got := post(path+"?list="+url.QueryEscape(list)+"&panel=versions", fields, http.StatusSeeOther); got != detail+"#versions" {
		t.Fatalf("lost detail panel: %q", got)
	}
	actions := "/findings/actions?" + list
	actionEditor := path + "?list=" + url.QueryEscape(list) + "&panel=actions"
	body = nativeConsoleRequest(t, srv, http.MethodGet, actions, http.StatusOK)
	for _, want := range []string{html.EscapeString(actionEditor), "手入力　本番", "1.2&lt;test&gt;", `id="action-` + id + `"`} {
		if !strings.Contains(body, want) {
			t.Errorf("missing action editor context %q", want)
		}
	}
	if form := findingsAPIRequest(t, srv, http.MethodGet, actionEditor, 200); !strings.Contains(form.Body.String(), html.EscapeString(actions+"#action-"+id)) {
		t.Fatal("lost action page on return")
	}
	post(editor, fields, http.StatusConflict)
	fields.Set("environment", "検証")
	fields.Set("revision", "0")
	fields.Set("exposure", "invalid")
	post(editor, fields, http.StatusBadRequest)
	fields.Set("exposure", "internal")
	fields.Set("version", "")
	post(path, fields, http.StatusSeeOther)
	body = nativeConsoleRequest(t, srv, http.MethodGet, "/findings/"+id, http.StatusOK)
	for _, want := range []string{"本番（手入力）", "検証（手入力）", "インターネット公開", "内部のみ", "1.2&lt;test&gt;"} {
		if !strings.Contains(body, want) {
			t.Errorf("missing manual value %q", want)
		}
	}
	if strings.Contains(body, "1.2<test>") {
		t.Fatal("unescaped deployment version")
	}
	sibling := findingsAPIRequest(t, srv, http.MethodGet, "/settings/finding-context/"+other, http.StatusOK).Body.String()
	if !strings.Contains(sibling, "本番") || strings.Contains(sibling, "1.2&lt;test&gt;") {
		t.Fatal("share names only")
	}
	asset := nativeConsoleRequest(t, srv, http.MethodGet, "/assets/"+data[id][0].AssetID, http.StatusOK)
	listAssets := nativeConsoleRequest(t, srv, http.MethodGet, "/assets", http.StatusOK)
	for _, page := range []string{asset, listAssets} {
		if !strings.Contains(page, "#asset-findings") || !strings.Contains(page, "案件ごとに環境を確認・入力") {
			t.Fatal("asset without source environment should link to its deployments")
		}
	}
	if !strings.Contains(asset, "1.2&lt;test&gt;") {
		t.Fatal("asset finding lost its local deployment")
	}
	results := savedResults(t, srv, url.Values{"environment": {"本番"}}.Encode(), http.StatusOK)
	if !strings.Contains(results, "検索結果 1件") {
		t.Fatal("environment filter must match the recorded finding only")
	}
	longName := strings.Repeat("本", 64)
	fields.Set("environment", longName)
	const assetQuery = "?limit=10&offset=0&source=dependabot"
	assetPath := "/assets/" + data[id][0].AssetID + assetQuery
	assetForm := path + "/from-asset" + assetQuery
	assetPage := nativeConsoleRequest(t, srv, http.MethodGet, assetPath, http.StatusOK)
	if !strings.Contains(assetPage, html.EscapeString(assetForm)) {
		t.Fatal("asset editor link lost query")
	}
	back := assetPath + "#deployment-" + id
	form := findingsAPIRequest(t, srv, http.MethodGet, assetForm, http.StatusOK)
	if !strings.Contains(form.Body.String(), html.EscapeString(back)) {
		t.Fatal("editor lost asset context")
	}
	post(path+"/from-asset?assets_query=bad", fields, http.StatusBadRequest)
	if got := post(assetForm, fields, http.StatusSeeOther); got != back {
		t.Fatalf("lost asset return: %q", got)
	}
	results = savedResults(t, srv, url.Values{"environment": {longName}}.Encode(), http.StatusOK)
	if !strings.Contains(results, "検索結果 1件") {
		t.Fatal("a 64-character saved name must be searchable")
	}
	if nativeSnapshot(t, db) != before {
		t.Fatal("manual entries changed source state")
	}
}

func TestDeploymentReasonReflectsManualVersion(t *testing.T) {
	for _, task := range []string{"配備版と修正版を照合", "利用中の版を確認"} {
		step := findingStep{Task: task, Reason: "配備状況は未確認"}
		if step.withDeployment(deploymentView{}) != step {
			t.Fatal("unknown version changed the reason")
		}
		updated := step.withDeployment(deploymentView{HasVersion: true})
		if !strings.Contains(updated.Reason, "手入力") || updated.Task != task {
			t.Errorf("inconsistent guidance for %q", task)
		}
	}
}
