package store

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func TestInvestigationAuditRollbackAndDetach(t *testing.T) {
	db, create, at := investigationFixture(t)
	ctx := t.Context()
	a, b := create.Findings[0], create.Findings[1]
	access := InvestigationAccess{Anchor: a, DecisionID: strings.Repeat("a", 64), ActorDigest: strings.Repeat("b", 64),
		Recheck: func(members []InvestigationMember) (time.Time, error) {
			if len(members) != 2 || members[0].AssetID == members[1].AssetID {
				return time.Time{}, errors.New("lost original scope")
			}
			return at, nil
		}}
	c, err := db.WriteAuditedInvestigation(ctx, create, access)
	if err != nil {
		t.Fatal(err)
	}
	detach := InvestigationChange{Action: "detach", ID: c.ID, Revision: 1, Target: b, Reason: "unrelated", Actor: "forged"}
	if _, err := db.RecordInvestigation(ctx, detach, at); err == nil {
		t.Fatal("local command accepted a protected operation")
	}
	// A duplicate decision ID makes the event insert fail after staging revision 2.
	if _, err := db.WriteAuditedInvestigation(ctx, detach, access); err == nil {
		t.Fatal("committed without an audit event")
	}
	if rows, err := db.CurrentInvestigations(ctx, b, 0); err != nil || len(rows) != 1 || rows[0].Revision != 1 {
		t.Fatalf("partial detach: %+v err=%v", rows, err)
	}
	access.DecisionID = strings.Repeat("c", 64)
	note := InvestigationChange{Action: "exception", ID: c.ID, Revision: 1, Target: b, Actor: "operator", Reason: "recorded", Approver: "reviewer",
		Control: "control", Evidence: "reference", Review: "review", Until: at.Add(time.Hour)}
	if _, err := db.RecordInvestigation(ctx, note, at); err != nil {
		t.Fatal(err)
	}
	detach.Revision = 2
	if _, err := db.WriteAuditedInvestigation(ctx, detach, access); !errors.Is(err, ErrInvestigationConflict) {
		t.Fatalf("detached with live exception: %v", err)
	}
	if _, err := db.RecordInvestigation(ctx, InvestigationChange{Action: "revoke", ID: c.ID, Revision: 2, Actor: "operator", Reason: "revoked", Target: b}, at); err != nil {
		t.Fatal(err)
	}
	detach.Revision = 3
	saved, err := db.WriteAuditedInvestigation(ctx, detach, access)
	if err != nil || len(saved.Findings) != 1 || saved.Findings[0] != a || len(saved.Exceptions) != 0 || saved.Actor != "web:"+access.ActorDigest {
		t.Fatalf("detach=%+v err=%v", saved, err)
	}
	for _, view := range []string{"due", "owner"} {
		page, err := db.QueryFindingsPage(ctx, FindingQuery{CaseOrder: view, Limit: 2})
		if err != nil || len(page.Items) != 2 || page.Items[0].ID != a || page.Items[0].Assignment.CaseID != c.ID || page.Items[1].Assignment.CaseID != "" {
			t.Fatalf("%s: page=%+v err=%v", view, page, err)
		}
	}
	rows, err := db.InvestigationHistory(ctx, c.ID, 0)
	if err != nil || len(rows) != 4 || len(rows[1].Findings) != 2 || rows[1].Exceptions[b].State(at) != "revoked" {
		t.Fatalf("history=%+v err=%v", rows, err)
	}
	// Changing even a detached member's persisted Asset must block the private history.
	if _, err := db.db.ExecContext(ctx, `UPDATE findings SET asset_id=(SELECT asset_id FROM findings WHERE id=?) WHERE id=?`, a, b); err != nil {
		t.Fatal(err)
	}
	if _, err := db.AuthorizedInvestigationHistory(ctx, c.ID, 0, access); !errors.Is(err, ErrInvestigationScope) {
		t.Fatalf("accepted inconsistent original asset: %v", err)
	}
}
