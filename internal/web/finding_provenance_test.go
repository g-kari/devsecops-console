package web

import (
	"encoding/json"
	"fmt"
	"html"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/model"
	"github.com/g-kari/dependabot-alert-notice/internal/store"
)

func TestFindingProvenanceDistinguishesNoPeerAndMissingEvidence(t *testing.T) {
	srv, db := newFindingsAPITestServer(t)
	one := seedConsoleDependabot(t, db, "alone", 1, "CVE-2099-1010")
	nonCVE := seedConsoleDependabot(t, db, "uncorrelated", 2, "GHSA-example")
	body := nativeConsoleRequest(t, srv, http.MethodGet, "/findings/"+one, http.StatusOK)
	if !strings.Contains(body, "比較不能　監視範囲内に他の記録がありません") || !strings.Contains(body, "検査の有無は不明") ||
		strings.Contains(body, nonCVE) || strings.Count(body, "data-evidence-for=") != 1 {
		t.Fatal("a single observation must not imply a negative scan")
	}
	body = nativeConsoleRequest(t, srv, http.MethodGet, "/findings/"+nonCVE, http.StatusOK)
	if strings.Contains(body, "data-evidence-for=") || strings.Contains(body, one) || !strings.Contains(body, "明示的な CVE がない") {
		t.Fatal("related observations shown without a canonical CVE")
	}
	at := time.Date(2026, 11, 7, 18, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		e    store.ActionEvidence
		note string
	}{
		{store.ActionEvidence{}, "観測記録なし・検査の有無は不明"},
		{store.ActionEvidence{ObservedAt: at, Ambiguous: true}, "同時刻の観測が複数"},
		{store.ActionEvidence{ObservedAt: at.Add(time.Hour)}, "収集時刻を確認できません"},
	} {
		if notes := strings.Join(observationNotes(tc.e, tc.e.Gaps(at)), " "); !strings.Contains(notes, tc.note) {
			t.Errorf("missing %q in %q", tc.note, notes)
		}
	}
}

func TestFindingProvenanceKeepsAnchorAndScopeAcrossPages(t *testing.T) {
	srv, db := newFindingsAPITestServer(t)
	ctx := t.Context()
	anchor, native := seedConsoleTrivy(t, db)
	at := time.Date(2026, 11, 7, 18, 0, 0, 1, time.UTC)
	srv.consoleNow = func() time.Time { return at.Add(time.Hour) }
	run, err := db.StartIngestRun(ctx, "dependabot", "example", at)
	if err != nil {
		t.Fatal(err)
	}
	const total = 201
	for i := 1; i <= total; i++ {
		alert := model.Alert{
			Owner: "example", Repo: fmt.Sprintf("service-%d", i%3), Number: i, State: "open",
			CVEID: "CVE-2099-0001", PackageName: "synthetic-package", PackageEcosystem: "npm",
			ManifestPath: "web/<app>/package-lock.json", FixedIn: "1.0.1",
		}
		if err := db.ObserveDependabot(ctx, alert, run.ID, at); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.FinishIngestRun(ctx, run.ID, "success", "full", "", at); err != nil {
		t.Fatal(err)
	}
	unrelated := seedConsoleDependabot(t, db, "other", 1, "CVE-2099-00010")
	before := nativeSnapshot(t, db)
	seen := map[string]bool{}
	for _, offset := range []int{0, 200, 400} {
		query := fmt.Sprintf("?limit=200&offset=%d", offset)
		body := nativeConsoleRequest(t, srv, http.MethodGet, "/findings/"+anchor+query, http.StatusOK)
		response := findingsAPIRequest(t, srv, http.MethodGet, "/api/v1/findings/"+anchor+"/related"+query, http.StatusOK)
		var page relatedConsolePage
		if err := json.Unmarshal(response.Body.Bytes(), &page); err != nil {
			t.Fatal(err)
		}
		if page.Total != total || page.AnchorID != anchor || page.Offset != offset || strings.Contains(body, unrelated) ||
			strings.Count(body, `data-evidence-for="`) != len(page.Items)+1 || strings.Contains(response.Body.String(), run.ID) {
			t.Fatalf("offset %d lost page bounds, anchor or JSON projection", offset)
		}
		for _, want := range []string{`data-evidence-for="` + anchor + `"`, native, "console-synthetic", "部分取得", "1.0.0", "sha256:" + strings.Repeat("a", 64), "2026-11-07T18:00:00Z", "201 件"} {
			if !strings.Contains(body, want) {
				t.Errorf("offset %d missing anchor value %q", offset, want)
			}
		}
		remaining := body
		for _, item := range page.Items {
			_, rest, found := strings.Cut(remaining, `data-evidence-for="`+item.ID+`"`)
			row, next, closed := strings.Cut(rest, "</article>")
			if !found || !closed || seen[item.ID] || item.ID == anchor {
				t.Fatalf("offset %d duplicated, skipped or reordered %s", offset, item.ID)
			}
			seen[item.ID], remaining = true, next
			for _, want := range []string{item.AssetID, item.SourceFindingID, run.ID, "example", "success · full", "2026-11-07T18:00:00.000000001Z",
				"web/&lt;app&gt;/package-lock.json", "記録版 不明", "修正版 1.0.1", "比較不能", "資産", "観測時刻", "収集範囲", "共通のリビジョン"} {
				if !strings.Contains(row, want) {
					t.Fatalf("offset %d record %s missing %q", offset, item.ID, want)
				}
			}
			if strings.Contains(row, "web/<app>") || strings.Contains(row, "古い観測") {
				t.Fatalf("incorrect path or freshness for %s", item.ID)
			}
		}
		if (offset == 0) != strings.Contains(body, `rel="next"`) || (offset > 0) != strings.Contains(body, `rel="prev"`) {
			t.Fatalf("incorrect navigation at offset %d", offset)
		}
	}
	if len(seen) != total {
		t.Fatalf("visited %d of %d related records", len(seen), total)
	}
	// A different queue page and its source filter must not select the reference.
	path := "/findings/" + anchor + "?list=limit%3D1%26offset%3D5%26source%3Ddependabot&limit=1&offset=200"
	contextual := nativeConsoleRequest(t, srv, http.MethodGet, path, http.StatusOK)
	for _, want := range []string{`data-evidence-for="` + anchor + `"`, "比較不能", "offset=199#related", "list=limit%3D1%26offset%3D5%26source%3Ddependabot"} {
		if !strings.Contains(contextual, want) {
			t.Fatalf("contextual detail lost %q", want)
		}
	}
	for _, bad := range []string{"limit=201", "offset=1000001", "limit=10&limit=20", "cve=CVE-2099-0001", "source=trivy"} {
		nativeConsoleRequest(t, srv, http.MethodGet, "/findings/"+anchor+"?"+bad, http.StatusBadRequest)
	}
	const board = "/findings/actions?cve=CVE-2099-0001&limit=200"
	first := nativeConsoleRequest(t, srv, http.MethodGet, board, http.StatusOK)
	_, after, ok := strings.Cut(first, `id="action-`)
	baseline, _, _ := strings.Cut(after, `"`)
	last := nativeConsoleRequest(t, srv, http.MethodGet, board+"&offset=200", http.StatusOK)
	if !ok || !seen[baseline] || !strings.Contains(last, "#action-"+baseline) || strings.Contains(last, "このページの基準記録") ||
		!strings.Contains(last, "先頭との違い") || !strings.Contains(last, "観測時刻") || !strings.Contains(last, "記録 全202件") {
		t.Fatal("CVE board changed its reference or counts after paging")
	}
	srv.consoleNow = func() time.Time { return at.Add(7 * 24 * time.Hour) }
	reverse := nativeConsoleRequest(t, srv, http.MethodGet, "/findings/"+baseline+"?limit=1&offset=200", http.StatusOK)
	for _, want := range []string{html.EscapeString(native), "比較不能", "古い観測（7日超）", "部分取得", "package-lock.json"} {
		if !strings.Contains(reverse, want) {
			t.Errorf("reverse comparison missing %q", want)
		}
	}
	if before != nativeSnapshot(t, db) {
		t.Fatal("reading provenance changed retained evidence or history")
	}
}
