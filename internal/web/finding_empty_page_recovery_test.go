package web

import (
	"html"
	"net/http"
	"net/url"
	"reflect"
	"regexp"
	"strings"
	"testing"
)

func TestFindingEmptyPageRecoveryKeepsFilters(t *testing.T) {
	srv, db := newFindingsAPITestServer(t)
	wanted := seedConsoleDependabot(t, db, "portal", 1, "CVE-2099-0001")
	other := seedConsoleDependabot(t, db, "worker", 2, "CVE-2099-0001")
	before := nativeSnapshot(t, db)
	for _, view := range []string{"asset", "focus"} {
		t.Run(view, func(t *testing.T) {
			want := url.Values{
				"q":             {"portal"},
				"source":        {"dependabot"},
				"source_status": {"active"},
				"severity":      {"high"},
				"cve":           {"CVE-2099-0001"},
				"limit":         {"5"},
				"view":          {view},
			}
			stale := want.Encode() + "&offset=50"
			body := nativeConsoleRequest(t, srv, http.MethodGet, "/findings?"+stale, http.StatusOK)
			if !strings.Contains(body, "一致する Finding がありません") || strings.Contains(body, `class="finding-item"`) {
				t.Fatal("expected an empty stale page")
			}
			_, tail, ok := strings.Cut(body, `<form method="get" action="/findings" class="finding-empty-recovery">`)
			if !ok {
				t.Fatal("missing recovery form for empty page")
			}
			form, _, ok := strings.Cut(tail, "</form>")
			if !ok || !strings.Contains(form, "現在の条件で先頭へ") {
				t.Fatal("missing recovery action")
			}
			submitted := url.Values{}
			input := regexp.MustCompile(`<input type="hidden" name="([^"]+)" value="([^"]*)">`)
			for _, m := range input.FindAllStringSubmatch(form, -1) {
				submitted.Add(html.UnescapeString(m[1]), html.UnescapeString(m[2]))
			}
			if !reflect.DeepEqual(submitted, want) {
				t.Fatalf("recovery form = %v, want %v", submitted, want)
			}
			recovered := nativeConsoleRequest(t, srv, http.MethodGet, "/findings?"+submitted.Encode(), http.StatusOK)
			if strings.Count(recovered, `class="finding-item"`) != 1 ||
				!strings.Contains(recovered, `/findings/`+wanted) ||
				strings.Contains(recovered, `/findings/`+other) ||
				strings.Contains(recovered, `class="finding-empty-recovery"`) {
				t.Fatal("recovery did not return to the matching first page")
			}
		})
	}
	noMatch := nativeConsoleRequest(t, srv, http.MethodGet, "/findings?q=nonexistent&view=asset&limit=5&offset=0", http.StatusOK)
	if !strings.Contains(noMatch, "一致する Finding がありません") || strings.Contains(noMatch, `class="finding-empty-recovery"`) {
		t.Fatal("empty first page must not offer stale-page recovery")
	}
	if nativeSnapshot(t, db) != before {
		t.Fatal("read-only recovery changed the stored records")
	}
}
