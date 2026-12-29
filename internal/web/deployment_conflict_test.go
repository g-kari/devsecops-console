package web

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/g-kari/dependabot-alert-notice/internal/store"
)

func TestDeploymentConflictIdentifiesCurrentEnvironment(t *testing.T) {
	srv, db := newFindingsAPITestServer(t)
	id := seedConsoleDependabot(t, db, "portal", 700, "CVE-2099-0700")
	post := func(env, version string, rev int64, status int) string {
		t.Helper()
		fields := url.Values{"csrf_token": {"test"}, "operation": {"save"}, "environment": {env}, "version": {version}, "revision": {strconv.FormatInt(rev, 10)}}
		req := httptest.NewRequest(http.MethodPost, "/settings/finding-context/"+id, strings.NewReader(fields.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.AddCookie(&http.Cookie{Name: "csrf_token", Value: "test"})
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		if rec.Code != status {
			t.Fatalf("%s %s: got %d, want %d", env, version, rec.Code, status)
		}
		return rec.Body.String()
	}
	prefix := strings.Repeat("x", 63)
	a, b := prefix+"A", prefix+"B"
	post(a, "first", 0, 303)
	post(b, "second", 0, 303)
	revisions := func() (int64, int64) {
		t.Helper()
		rows, err := db.FindingContexts(t.Context(), []string{id})
		if err != nil || len(rows[id]) != 2 {
			t.Fatalf("contexts: %v, %v", rows, err)
		}
		return rows[id][0].Revision, rows[id][1].Revision
	}
	ra, rb := revisions()
	post(b, "latest", rb, 303)
	post(a, "independent", ra, 303)
	_, current := revisions()
	body := post(b, "stale", rb, 409)
	_, rest, ok := strings.Cut(body, `role="alert"`)
	notice, _, end := strings.Cut(rest, "</p>")
	target := "version-" + strconv.FormatInt(current, 10)
	if !ok || !end || !strings.Contains(notice, b) || !strings.Contains(notice, `href="#`+target+`"`) {
		t.Fatalf("wrong conflict notice: %s", notice)
	}
	for _, want := range []string{
		`id="` + target + `" type="text" name="version" maxlength="128" value="latest"`,
		`value="independent"`,
		`配備版（任意）<span class="assistive">　` + b,
		`公開範囲（任意）<span class="assistive">　` + b,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("missing %q", want)
		}
	}
	if err := db.DeleteFindingContext(t.Context(), store.FindingContext{FindingID: id, Environment: b, Revision: current}); err != nil {
		t.Fatal(err)
	}
	body = post(b, "removed", current, 409)
	_, rest, ok = strings.Cut(body, `role="alert"`)
	notice, _, end = strings.Cut(rest, "</p>")
	if !ok || !end || !strings.Contains(notice, b) || strings.Contains(notice, "href=") {
		t.Fatalf("wrong notice for removed environment: %s", notice)
	}
	_, after, _ := strings.Cut(rest, "</p>")
	back := `href="/findings/` + id + `#deployment">変更せずに戻る</a>`
	beforeEntry, _, found := strings.Cut(after, `<section class="deployment-entry"`)
	if !strings.Contains(notice, "削除") || !strings.Contains(notice, "保存していません") ||
		!found || !strings.Contains(beforeEntry, back) || strings.Count(after, back) != 1 {
		t.Fatalf("expected deletion notice and return before other environments: %s %s", notice, beforeEntry)
	}
}
