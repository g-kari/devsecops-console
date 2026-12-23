package store

import (
	"strings"
	"testing"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/model"
)

func TestTodayReview(t *testing.T) {
	for _, cause := range []string{"expiry", "severity", "reopen"} {
		t.Run(cause, func(t *testing.T) {
			x := newReviewFixture(t)
			x.change("request", 0, "analyst")
			x.change("approve", 1, "admin")
			read := func(owner int, filter string) TodayPage {
				p, err := x.db.QueryToday(t.Context(), x.at, owner, filter, 30, 0)
				if err != nil {
					t.Fatal(err)
				}
				return p
			}
			if len(read(0, "").Items) != 0 || len(read(1, "").Items) != 1 || read(-1, "review").Total != 0 {
				t.Fatal("assignment or approval")
			}
			x.at = x.c.Due.Add(-time.Nanosecond)
			if read(-1, "overdue").Total != 0 {
				t.Fatal("early deadline")
			}
			x.at = x.c.Due
			if read(-1, "overdue").Total != 1 {
				t.Fatal("deadline")
			}
			switch cause {
			case "expiry":
				x.at = x.c.Exceptions[x.target.Finding.ID].Until
			case "severity":
				x.observe("open", model.SeverityCritical)
				x.at = x.at.Add(time.Minute)
				x.observe("open", model.SeverityHigh)
			case "reopen":
				x.observe("fixed", model.SeverityHigh)
				x.at = x.at.Add(time.Minute)
				x.observe("open", model.SeverityHigh)
			}
			p := read(1, "review")
			if p.Total != 1 || !p.Items[0].Review || !p.Items[0].Overdue || !strings.Contains(p.Items[0].Reason, "再審査") {
				t.Fatalf("%+v", p)
			}
			if got := x.read(); got.Revision != 2 || (got.State != "expired" && got.State != "review_required") {
				t.Fatal(got.State)
			}
		})
	}
}
func TestTodayOrder(t *testing.T) {
	s := newSecurityQueryTestStore(t)
	at := time.Now().UTC()
	insertSecurityQueryAsset(t, s, "a", "org/r")
	for _, id := range []string{"a", "b"} {
		insertSecurityQueryFinding(t, s, id, "a", "high", "active", at, map[string]any{"installed_version": "2"})
	}
	if err := s.SaveFindingContext(t.Context(), FindingContext{FindingID: "b", Environment: "prod", DeployedVersion: "2"}); err != nil {
		t.Fatal(err)
	}
	for i, id := range []string{"b", "a"} {
		p, err := s.QueryToday(t.Context(), at, 0, "", 1, i)
		if err != nil || p.Total != 2 || len(p.Items) != 1 || p.Items[0].ID != id || p.Items[0].Production != (i == 0) {
			t.Fatalf("%v %+v", err, p)
		}
	}
}

func TestTodayOwnerSwitch(t *testing.T) {
	db, create, at := investigationFixture(t)
	ids := create.Findings
	for i, owner := range []string{"z-private", "a-private"} {
		create.Owner = owner
		create.Findings = []string{ids[i]}
		if _, err := db.RecordInvestigation(t.Context(), create, at); err != nil {
			t.Fatal(err)
		}
	}
	for n, want := range []string{ids[1], ids[0]} {
		page, err := db.QueryToday(t.Context(), at, n+1, "", 1, 0)
		if err != nil || page.Total != 1 || len(page.Owners) != 2 || page.Items[0].ID != want {
			t.Fatalf("group %d %+v %v", n+1, page, err)
		}
	}
}
