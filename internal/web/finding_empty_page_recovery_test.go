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
	detail, err := db.GetFindingDetail(t.Context(), wanted)
	if err != nil {
		t.Fatal(err)
	}
	before := nativeSnapshot(t, db)
	for _, view := range []string{"asset", "focus"} {
		t.Run(view, func(t *testing.T) {
			want := url.Values{
				"q":             {"portal"},
				"source":        {"dependabot"},
				"source_status": {"active"},
				"severity":      {"high"},
				"cve":           {"CVE-2099-0001"},
				"asset_id":      {detail.Asset.ID},
				"limit":         {"5"},
				"view":          {view},
			}
			stale := want.Encode() + "&offset=50"
			body := nativeConsoleRequest(t, srv, http.MethodGet, "/findings?"+stale, http.StatusOK)
			if strings.Contains(body, `class="finding-item"`) {
				t.Fatal("expected an empty stale page")
			}
			if !strings.Contains(body, "このページに Finding がありません") ||
				!strings.Contains(body, "検索条件に一致する Finding は 1 件あります。") ||
				strings.Contains(body, "一致する Finding がありません") {
				t.Error("positive total must distinguish an empty page from no matching Findings")
			}
			if strings.Contains(body, `rel="prev"`) {
				t.Error("far stale positive page must not offer an empty previous page")
			}

			// The actual page size is one in focus view, even with requested limit=5.
			adjacentOffset, pastAdjacentOffset := "5", "6"
			if view == "focus" {
				adjacentOffset, pastAdjacentOffset = "1", "2"
			}
			pastAdjacent := nativeConsoleRequest(t, srv, http.MethodGet, "/findings?"+want.Encode()+"&offset="+pastAdjacentOffset, http.StatusOK)
			if strings.Contains(pastAdjacent, `class="finding-item"`) ||
				!strings.Contains(pastAdjacent, "検索条件に一致する Finding は 1 件あります。") {
				t.Fatal("expected positive empty page beyond its populated previous page")
			}
			if strings.Contains(pastAdjacent, `rel="prev"`) {
				t.Error("previous page at exactly the filtered total has no results")
			}

			adjacent := nativeConsoleRequest(t, srv, http.MethodGet, "/findings?"+want.Encode()+"&offset="+adjacentOffset, http.StatusOK)
			if strings.Contains(adjacent, `class="finding-item"`) {
				t.Fatal("expected adjacent empty page")
			}
			prevLink := regexp.MustCompile(`rel="prev" href="([^"]+)"`).FindStringSubmatch(adjacent)
			if len(prevLink) != 2 {
				t.Fatal("missing previous link to populated page")
			}
			previousPath := html.UnescapeString(prevLink[1])
			want.Set("offset", "0")
			if previousPath != "/findings?"+want.Encode() {
				t.Fatalf("previous link = %q, want %q", previousPath, "/findings?"+want.Encode())
			}
			want.Del("offset")
			previous := nativeConsoleRequest(t, srv, http.MethodGet, previousPath, http.StatusOK)
			if strings.Count(previous, `class="finding-item"`) != 1 ||
				!strings.Contains(previous, `/findings/`+wanted) ||
				strings.Contains(previous, `/findings/`+other) ||
				strings.Contains(previous, `rel="prev"`) {
				t.Fatal("previous link did not recover the matching first page")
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
			want.Set("q", "nonexistent")
			for _, offset := range []string{"0", "50"} {
				noMatch := nativeConsoleRequest(t, srv, http.MethodGet, "/findings?"+want.Encode()+"&offset="+offset, http.StatusOK)
				if strings.Contains(noMatch, `class="finding-item"`) ||
					!strings.Contains(noMatch, "一致する Finding がありません") ||
					strings.Contains(noMatch, "検索条件に一致する Finding は") {
					t.Errorf("zero total at offset %s must report no matching Findings", offset)
				}
				if strings.Contains(noMatch, `class="finding-empty-recovery"`) ||
					strings.Contains(noMatch, `rel="prev"`) ||
					strings.Contains(noMatch, "先頭ページから確認してください") {
					t.Errorf("zero total at offset %s must not offer unnecessary pagination recovery", offset)
				}
			}
		})
	}
	if nativeSnapshot(t, db) != before {
		t.Fatal("read-only recovery changed the stored records")
	}
}
