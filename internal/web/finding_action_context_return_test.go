package web

import (
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"testing"

	"github.com/g-kari/dependabot-alert-notice/internal/webauth"
)

func TestActionContextEditorPreservesOriginalFilteredQueue(t *testing.T) {
	srv, db := newFindingsAPITestServer(t)
	ids := []string{
		seedConsoleDependabot(t, db, "alpha", 1, "CVE-2099-0001"),
		seedConsoleDependabot(t, db, "beta", 2, "CVE-2099-0001"),
		seedConsoleDependabot(t, db, "gamma", 3, "CVE-2099-0001"),
	}
	before := nativeSnapshot(t, db)
	const queue = "/findings?cve=CVE-2099-0001&limit=1&offset=2&source=dependabot&view=asset"
	const firstBoard = "/findings/actions?cve=CVE-2099-0001&limit=1&offset=0&queue_offset=2&source=dependabot&view=asset"
	const cardList = "cve=CVE-2099-0001&limit=1&offset=1&source=dependabot&view=asset"
	const board = "/findings/actions?cve=CVE-2099-0001&limit=1&offset=1&queue_offset=2&source=dependabot&view=asset"
	if body := nativeConsoleRequest(t, srv, http.MethodGet, queue, http.StatusOK); !strings.Contains(body, html.EscapeString(firstBoard)) {
		t.Fatal("filtered queue did not link to the action board")
	}
	if body := nativeConsoleRequest(t, srv, http.MethodGet, firstBoard, http.StatusOK); !strings.Contains(body, html.EscapeString(board)) {
		t.Fatal("action board did not retain original queue on card pagination")
	}
	page := nativeConsoleRequest(t, srv, http.MethodGet, board, http.StatusOK)
	id := ""
	for _, candidate := range ids {
		if strings.Contains(page, `id="action-`+candidate+`"`) {
			if id != "" {
				t.Fatal("more than one card record in one-card fixture")
			}
			id = candidate
		}
	}
	if id == "" {
		t.Fatal("expected one action card")
	}
	editor := "/settings/finding-context/" + url.PathEscape(id) + "?" + url.Values{
		"list": {cardList}, "panel": {"actions"}, "queue_offset": {"2"},
	}.Encode()
	if !strings.Contains(page, html.EscapeString(editor)) {
		t.Error("editor link lost original filtered queue offset")
	}
	r := findingsAPIRequest(t, srv, http.MethodGet, editor, http.StatusOK)
	back := board + "#action-" + id
	if !strings.Contains(r.Body.String(), html.EscapeString(back)) {
		t.Error("editor cancel/back link lost action page or original queue")
	}
	var cookie *http.Cookie
	for _, c := range r.Result().Cookies() {
		if c.Name == "csrf_token" {
			cookie = c
		}
	}
	if cookie == nil {
		t.Fatal("missing CSRF cookie")
	}
	fields := url.Values{"csrf_token": {cookie.Value}, "environment": {"fixture-env"}, "operation": {"save"}, "revision": {"0"}}
	req := httptest.NewRequest(http.MethodPost, editor, strings.NewReader(fields.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(cookie)
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != back {
		t.Fatalf("save return = %d %q, want %q", w.Code, w.Header().Get("Location"), back)
	}
	if body := nativeConsoleRequest(t, srv, http.MethodGet, board, http.StatusOK); !strings.Contains(body, html.EscapeString(queue)) || !strings.Contains(body, "fixture-env") {
		t.Fatal("returned board lost original filtered queue or saved context")
	}
	nativeConsoleRequest(t, srv, http.MethodGet, queue, http.StatusOK)
	contexts, err := db.FindingContexts(t.Context(), ids)
	if err != nil || len(contexts[id]) != 1 || contexts[id][0].Environment != "fixture-env" {
		t.Fatalf("expected one local manual entry, got %v", err)
	}
	for _, candidate := range ids {
		if candidate != id && len(contexts[candidate]) != 0 {
			t.Error("context editor changed unrelated finding")
		}
	}
	if nativeSnapshot(t, db) != before {
		t.Error("manual entry changed original source evidence")
	}
}

func TestActionContextEditorValidatesQueueOffsetAndKeepsOtherPanels(t *testing.T) {
	srv, db := newFindingsAPITestServer(t)
	id := seedConsoleDependabot(t, db, "alpha", 1, "CVE-2099-0001")
	path := "/settings/finding-context/" + url.PathEscape(id)
	const list = "limit=1&offset=0&source=dependabot"
	const board = "/findings/actions?limit=1&offset=0&source=dependabot"
	const queue = "/findings?limit=1&offset=0&source=dependabot"
	editor := path + "?list=" + url.QueryEscape(list) + "&panel=actions"
	page := findingsAPIRequest(t, srv, http.MethodGet, editor, http.StatusOK)
	if !strings.Contains(page.Body.String(), html.EscapeString(board+"#action-"+id)) {
		t.Error("existing action editor without queue offset changed")
	}
	for _, tc := range []struct {
		panel, back string
	}{
		{"queue", queue + "#row-" + id},
		{"decision", "/findings/" + id + "?list=" + url.QueryEscape(list) + "#decision"},
		{"versions", "/findings/" + id + "?list=" + url.QueryEscape(list) + "#versions"},
	} {
		body := findingsAPIRequest(t, srv, http.MethodGet, path+"?list="+url.QueryEscape(list)+"&panel="+tc.panel, http.StatusOK).Body.String()
		if !strings.Contains(body, html.EscapeString(tc.back)) {
			t.Errorf("existing %s panel return changed", tc.panel)
		}
	}
	var cookie *http.Cookie
	for _, c := range page.Result().Cookies() {
		if c.Name == "csrf_token" {
			cookie = c
		}
	}
	if cookie == nil {
		t.Fatal("missing CSRF cookie")
	}
	for _, tc := range []struct {
		name, input, canonical string
	}{
		{"zero", "0", "0"},
		{"padded", "0002", "2"},
		{"maximum", "1000000", "1000000"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			query := url.Values{"limit": {"1"}, "offset": {"0"}, "source": {"dependabot"}, "queue_offset": {tc.canonical}}
			want := "/findings/actions?" + query.Encode() + "#action-" + id
			body := findingsAPIRequest(t, srv, http.MethodGet, editor+"&queue_offset="+tc.input, http.StatusOK).Body.String()
			if !strings.Contains(body, html.EscapeString(want)) {
				t.Error("valid queue offset not preserved/canonicalized")
			}
		})
	}
	before, err := db.FindingContexts(t.Context(), []string{id})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, query string
	}{
		{"empty", "panel=actions&queue_offset="},
		{"duplicate", "panel=actions&queue_offset=1&queue_offset=2"},
		{"larger_than_max", "panel=actions&queue_offset=1000001"},
		{"negative", "panel=actions&queue_offset=-1"},
		{"invalid", "panel=actions&queue_offset=other"},
		{"url", "panel=actions&queue_offset=https%3A%2F%2Fexample.invalid"},
		{"queue_panel", "panel=queue&queue_offset=1"},
		{"versions_panel", "panel=versions&queue_offset=1"},
		{"decision_panel", "panel=decision&queue_offset=1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			target := path + "?list=" + url.QueryEscape(list) + "&" + tc.query
			nativeConsoleRequest(t, srv, http.MethodGet, target, http.StatusBadRequest)
			fields := url.Values{"csrf_token": {cookie.Value}, "environment": {"not-saved"}, "operation": {"save"}, "revision": {"0"}}
			r := httptest.NewRequest(http.MethodPost, target, strings.NewReader(fields.Encode()))
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			r.AddCookie(cookie)
			w := httptest.NewRecorder()
			srv.Handler().ServeHTTP(w, r)
			if w.Code != http.StatusBadRequest || w.Header().Get("Location") != "" {
				t.Errorf("invalid editor input = %d %q", w.Code, w.Header().Get("Location"))
			}
		})
	}
	detail, err := db.GetFindingDetail(t.Context(), id)
	if err != nil {
		t.Fatal(err)
	}
	f := newAccessFixture(t, "asset:"+detail.Asset.ID, webauth.Viewer)
	h := srv.protectedHandler(srv.routes(), f.gate)
	serveAccess(t, h, f.request(http.MethodGet, editor+"&queue_offset=2", nil), http.StatusForbidden)
	serveAccess(t, h, f.request(http.MethodPost, editor+"&queue_offset=2", url.Values{
		"csrf_token": {f.session.token()}, "environment": {"not-saved"}, "operation": {"save"}, "revision": {"0"},
	}), http.StatusForbidden)
	after, err := db.FindingContexts(t.Context(), []string{id})
	if err != nil || !reflect.DeepEqual(before, after) {
		t.Fatal("invalid context or denied request changed manual entries")
	}
}
