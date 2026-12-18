package web

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/g-kari/dependabot-alert-notice/internal/linear"
)

func TestLinearConsoleIsReadOnlyAndScopesRedirects(t *testing.T) {
	srv, db := newFindingsAPITestServer(t)
	id := seedConsoleDependabot(t, db, "demo", 1, "CVE-2099-0001")
	ctx := context.Background()
	d, err := db.GetFindingDetail(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	path := "/findings/" + id
	if body := nativeConsoleRequest(t, srv, http.MethodGet, path, 200); !strings.Contains(body, "linear preview --finding "+id) {
		t.Fatal("missing preview instructions")
	}
	const actor = "00000000-0000-4000-8000-000000000001"
	team := linear.Team{ID: "00000000-0000-4000-8000-000000000002", Key: "DEV"}
	issue := linear.Issue{ID: "00000000-0000-4000-8000-000000000003", Team: team, Identifier: "DEV-42", URL: "https://linear.app/demo/issue/DEV-42/hidden-title"}
	issue.State.Name = "Done <test>"
	if err := db.LinkLinear(ctx, d.Finding.Finding, issue, actor); err != nil {
		t.Fatal(err)
	}
	other := linear.Team{ID: "00000000-0000-4000-8000-000000000004", Key: "APP"}
	if _, err := db.ReserveLinear(ctx, d.Finding.Finding, other, actor, strings.Repeat("a", 64)); err != nil {
		t.Fatal(err)
	}
	before := nativeSnapshot(t, db)
	open := path + "/linear/" + team.ID
	for _, target := range []string{path, path + "?list=view%3Dasset"} {
		body := nativeConsoleRequest(t, srv, http.MethodGet, target, 200)
		for _, want := range []string{"DEV-42", "Done &lt;test&gt;", "起票結果が未確認", "linear sync", open} {
			if !strings.Contains(body, want) {
				t.Fatalf("missing %q on %s", want, target)
			}
		}
		if strings.Contains(body, "hidden-title") || strings.Contains(body, `href="https://linear.app`) {
			t.Fatal("external URL leaked")
		}
	}
	w := findingsAPIRequest(t, srv, http.MethodGet, open, http.StatusFound)
	if w.Header().Get("Location") != "https://linear.app/demo/issue/DEV-42" || w.Header().Get("Referrer-Policy") != "no-referrer" {
		t.Fatal("incorrect Linear link")
	}
	findingsAPIRequest(t, srv, http.MethodGet, path+"/linear/"+other.ID, http.StatusNotFound)
	findingsAPIRequest(t, srv, http.MethodGet, open+"?url=other", http.StatusBadRequest)
	findingsAPIRequest(t, srv, http.MethodPost, open, http.StatusMethodNotAllowed)
	if nativeSnapshot(t, db) != before {
		t.Fatal("opening links mutated the finding")
	}
}
