package web

import (
	"context"
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/store"
)

func TestFindingCaseOrderBeforePaginationAndWithoutOwnerNames(t *testing.T) {
	srv, db := newFindingsAPITestServer(t)
	const cve = "CVE-2099-0001"
	a := seedConsoleDependabot(t, db, "api", 1, cve)
	b := seedConsoleDependabot(t, db, "portal", 2, cve)
	c := seedConsoleDependabot(t, db, "worker", 3, cve)
	d := seedConsoleDependabot(t, db, "no-open-case", 4, cve)
	at := time.Date(2026, 11, 9, 0, 0, 0, 0, time.UTC)
	record := func(change store.InvestigationChange) store.Investigation {
		t.Helper()
		change.Actor, change.Reason, change.Name = "private-actor", "private-reason", "private-name"
		inv, err := db.RecordInvestigation(t.Context(), change, at)
		if err != nil {
			t.Fatal(err)
		}
		return inv
	}
	create := func(owner string, due time.Time, ids ...string) store.Investigation {
		return record(store.InvestigationChange{Action: "create", Owner: owner, Due: due, Findings: ids})
	}
	// Multiple linked cases must neither duplicate nor split a finding. A closed
	// revision and the exception deadline must never determine the order.
	create("private-z", at.Add(4*time.Hour), a, c)
	early := create("private-z", at.Add(time.Hour), b)
	create("private-a", at.Add(time.Hour+time.Nanosecond), c)
	changed := create("private-z", at.Add(5*time.Hour), a)
	record(store.InvestigationChange{Action: "update", ID: changed.ID, Revision: 1, Owner: "private-a", Due: at.Add(2 * time.Hour)})
	closed := create("private-a", at.Add(time.Minute), d)
	record(store.InvestigationChange{Action: "update", ID: closed.ID, Revision: 1, Status: "closed"})
	record(store.InvestigationChange{Action: "exception", ID: changed.ID, Revision: 2, Target: a, Until: at.Add(time.Minute),
		Approver: "private-x", Evidence: "private-e", Control: "private-c", Review: "private-r"})
	before := nativeSnapshot(t, db)
	cases, err := db.CurrentInvestigations(t.Context(), "", 0)
	if err != nil {
		t.Fatal(err)
	}
	for view, order := range map[string][]string{"due": {b, c, a, d}, "owner": {c, a, b, d}} {
		query := "cve=" + cve + "&limit=4&offset=0&view=" + view
		body := nativeConsoleRequest(t, srv, http.MethodGet, "/findings?"+query, http.StatusOK)
		for _, want := range []string{"担当別", "期限順", "期限未設定", "2026-11-09T01:00:00.000000001Z", early.ID, changed.ID} {
			if !strings.Contains(body, want) {
				t.Errorf("view %s missing %s", view, want)
			}
		}
		if strings.Contains(body, "private-") || strings.Contains(body, closed.ID) || strings.Count(body, `class="finding-item"`) != 4 {
			t.Fatalf("view %s disclosed case text, selected a closed case or changed the count", view)
		}
		if view == "owner" && (!strings.Contains(body, "担当グループ 1") || strings.Count(body, `class="finding-group-heading"`) != 3) {
			t.Fatal("expected two anonymous owner groups and one unassigned group")
		}
		for _, id := range order {
			_, rest, found := strings.Cut(body, `id="row-`+id+`"`)
			if !found {
				t.Fatalf("view %s out of order at %s", view, id)
			}
			body = rest
		}
		page := nativeConsoleRequest(t, srv, http.MethodGet, "/findings?view="+view+"&limit=1&offset=1", http.StatusOK)
		if !strings.Contains(page, `id="row-`+order[1]+`"`) || !strings.Contains(page, "offset=2&amp;view="+view) {
			t.Fatalf("%s applied order after paging", view)
		}
		detail := nativeConsoleRequest(t, srv, http.MethodGet, "/findings/"+order[1]+"?list="+url.QueryEscape(query), http.StatusOK)
		if strings.Contains(detail, "private-") || !strings.Contains(detail, "view="+view) {
			t.Fatalf("%s failed to preserve the return context privately", view)
		}
		actions := nativeConsoleRequest(t, srv, http.MethodGet, "/findings/actions?view="+view+"&limit=1&offset=1", http.StatusOK)
		if !strings.Contains(actions, order[1]) || strings.Contains(actions, "private-") {
			t.Fatalf("%s changed page membership in actions", view)
		}
	}
	after, err := db.CurrentInvestigations(t.Context(), "", 0)
	if err != nil || !reflect.DeepEqual(cases, after) || nativeSnapshot(t, db) != before {
		t.Fatal("viewing case order changed persisted records")
	}
}

func TestInvestigationSummaryNeverExposesPrivateCaseText(t *testing.T) {
	srv, db := newFindingsAPITestServer(t)
	id := seedConsoleDependabot(t, db, "case-test", 1, "CVE-2099-0001")
	at := time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
	c, err := db.RecordInvestigation(context.Background(), store.InvestigationChange{
		Action: "create", Actor: "private-actor", Reason: "private-reason", Name: "private-case",
		Owner: "private-owner", Due: at.Add(time.Hour), Findings: []string{id},
	}, at)
	if err != nil {
		t.Fatal(err)
	}
	for _, suffix := range []string{"", "?list=source%3Ddependabot"} {
		body := nativeConsoleRequest(t, srv, http.MethodGet, "/findings/"+id+suffix, http.StatusOK)
		if !strings.Contains(body, c.ID) || !strings.Contains(body, "期限超過") {
			t.Errorf("case reference or deadline missing on detail %q", suffix)
		}
		for _, private := range []string{c.Name, c.Owner, c.Reason, c.Actor} {
			if strings.Contains(body, private) {
				t.Errorf("private case text exposed on detail %q", suffix)
			}
		}
	}
}
