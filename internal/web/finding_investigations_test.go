package web

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/store"
)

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
