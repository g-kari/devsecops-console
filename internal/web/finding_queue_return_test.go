package web

import (
	"html"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/g-kari/dependabot-alert-notice/internal/store"
)

func TestSelectedFindingOffersImmediateReturnToSameQueueRow(t *testing.T) {
	srv, db := newFindingsAPITestServer(t)
	for number := 41; number <= 43; number++ {
		seedConsoleDependabot(t, db, "service", number, "CVE-2099-0001")
	}
	page, err := db.QueryFindingsPage(t.Context(), store.FindingQuery{Limit: 3})
	if err != nil || len(page.Items) != 3 {
		t.Fatalf("read synthetic findings: count=%d err=%v", len(page.Items), err)
	}
	id := page.Items[1].ID
	for _, view := range []string{"", "&view=cve"} {
		query := "limit=2&offset=1&q=example%2F&source=dependabot" + view
		body := nativeConsoleRequest(t, srv, http.MethodGet, "/findings/"+id+"?list="+url.QueryEscape(query), http.StatusOK)
		_, selected, found := strings.Cut(body, `href="#decision" id="row-`+id+`" aria-current="true" autofocus`)
		_, next, closed := strings.Cut(selected, "</h3>")
		href := `href="/findings?` + html.EscapeString(query) + "#row-" + id + `"`
		if !found || !closed || !strings.HasPrefix(strings.TrimSpace(next), `<a class="finding-skip" `+href+`>対応一覧へ戻る</a>`) ||
			strings.Count(body, href) != 2 {
			t.Errorf("%s: expected a shortcut immediately after the selected link matching the decision pane return URL", query)
		}
		for _, path := range []string{"/findings?" + query, "/findings/" + id + "?list=" + url.QueryEscape("limit=1&offset=0"+view)} {
			page := nativeConsoleRequest(t, srv, http.MethodGet, path, http.StatusOK)
			if strings.Contains(page, "#row-") {
				t.Errorf("%s: unexpected return target without a selected row", path)
			}
		}
	}
}
