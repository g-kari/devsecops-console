package store

import (
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/model"
)

func TestInvestigationReopenRequiresMatchingSourceActor(t *testing.T) {
	for _, tc := range []struct {
		name     string
		actors   []string
		evidence int
		allow    bool
	}{
		{"wrong actor only", []string{"other"}, 0, false},
		{"matching actor only", []string{"trivy"}, 0, true},
		{"mixed rejects foreign observation", []string{"trivy", "other"}, 1, false},
		{"mixed preserves matching evidence", []string{"trivy", "other"}, 0, true},
		{"older transition from same source", []string{"trivy", "trivy"}, 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			db := newSecurityQueryTestStore(t)
			at := time.Date(2026, 11, 5, 10, 0, 0, 0, time.UTC)
			const id = "finding-a"
			insertSecurityQueryAsset(t, db, "asset-a", "example/app")
			insertSecurityQueryFinding(t, db, id, "asset-a", "high", "active", at, nil)
			c, err := db.RecordInvestigation(ctx, InvestigationChange{
				Action: "create", Findings: []string{id}, Name: "test", Owner: "team", Actor: "analyst", Reason: "review", Due: at.Add(time.Hour),
			}, at)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := db.RecordInvestigation(ctx, InvestigationChange{
				Action: "update", ID: c.ID, Revision: 1, Status: "closed", Actor: "analyst", Reason: "done",
			}, at); err != nil {
				t.Fatal(err)
			}
			before, err := db.InvestigationHistory(ctx, c.ID, 0)
			if err != nil || len(before) != 2 || before[0].Revision != 2 || before[0].Status != "closed" {
				t.Fatalf("expected closed revision 2, got %+v err=%v", before, err)
			}
			for i := range tc.actors {
				insertSecurityQueryObservation(t, db, id, "trivy", i, at.Add(time.Duration(i+1)*time.Second))
			}
			observations, err := db.QueryObservations(ctx, id)
			if err != nil || len(observations) != len(tc.actors) {
				t.Fatalf("observations=%v err=%v", observations, err)
			}
			// Every evidence link except the specified actor matches the observation.
			for i, o := range observations {
				e := storedSourceTransition{
					Event: model.Event{ID: "transition-" + o.ID, EntityID: id, EventType: "finding.source_status_changed",
						Actor: tc.actors[i], Timestamp: o.ObservedAt, AfterRef: o.Fingerprint},
					PreviousSourceStatus: model.SourceStatusResolved, NextSourceStatus: model.SourceStatusActive,
					ObservationID: o.ID, IngestRunID: o.IngestRunID,
				}
				if _, err := db.db.ExecContext(ctx, `INSERT INTO events
					(id,entity_id,event_type,actor,timestamp,before_ref,after_ref,body_json) VALUES(?,?,?,?,?,?,?,?)`,
					e.ID, e.EntityID, e.EventType, e.Actor, e.Timestamp.Format(time.RFC3339Nano), e.BeforeRef, e.AfterRef, securityQueryTestJSON(t, e)); err != nil {
					t.Fatal(err)
				}
			}
			access := InvestigationAccess{Anchor: id, DecisionID: strings.Repeat("a", 64), ActorDigest: strings.Repeat("b", 64),
				Recheck: func([]InvestigationMember) (time.Time, error) { return at.Add(time.Minute), nil }}
			evidence := observations[tc.evidence].ID
			_, reopenErr := db.WriteAuditedInvestigation(ctx, InvestigationChange{
				Action: "reopen", ID: c.ID, Revision: 2, Target: id, Evidence: evidence, Reason: "recheck",
			}, access)
			after, err := db.InvestigationHistory(ctx, c.ID, 0)
			if err != nil {
				t.Fatal(err)
			}
			events, err := db.QueryEvents(ctx, c.ID)
			if err != nil {
				t.Fatal(err)
			}
			if got, err := db.QueryObservations(ctx, id); err != nil || !reflect.DeepEqual(got, observations) {
				t.Fatalf("observations changed: %+v err=%v", got, err)
			}
			if !tc.allow {
				if !errors.Is(reopenErr, ErrInvestigationConflict) || !reflect.DeepEqual(after, before) || len(events) != 0 {
					t.Fatalf("expected conflict with unchanged revision 2 and no receipt, got err=%v revisions=%d events=%d", reopenErr, len(after), len(events))
				}
				return
			}
			if reopenErr != nil || len(after) != 3 || after[0].Revision != 3 || after[0].Status != "in_progress" ||
				after[0].EvidenceRef != evidence || !reflect.DeepEqual(after[1:], before) || len(events) != 1 || events[0].ID != access.DecisionID {
				t.Fatalf("expected audited revision 3 using %s, got err=%v history=%+v events=%+v", evidence, reopenErr, after, events)
			}
		})
	}
}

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

func TestInvestigationReopenAfterLateObservationKeepsDailyHistory(t *testing.T) {
	db, q, id := trendFixture(t)
	ctx := t.Context()
	c, err := db.RecordInvestigation(ctx, InvestigationChange{
		Action: "create", Actor: "analyst", Reason: "review", Findings: []string{id},
		Name: "case", Owner: "team", Due: q.Start.Add(12 * time.Hour),
	}, q.Start)
	if err != nil {
		t.Fatal(err)
	}
	closeCase := func(revision int, at time.Time) {
		t.Helper()
		if _, err := db.RecordInvestigation(ctx, InvestigationChange{
			Action: "update", ID: c.ID, Revision: revision, Status: "closed", Actor: "analyst", Reason: "done",
		}, at); err != nil {
			t.Fatal(err)
		}
	}
	observe := func(state string, hour int) string {
		t.Helper()
		run, items := codeScanningImportFixture(t, state, q.Start.Add(time.Duration(hour)*time.Hour), 110+hour)
		if _, err := db.ImportSecurityFindings(ctx, run, items); err != nil {
			t.Fatal(err)
		}
		return items[0].Observation.ID
	}
	observe("fixed", 2)
	closeCase(1, q.Start.Add(2*time.Hour))
	evidence := observe("open", 3)
	observe("fixed", 1)
	detail, err := db.GetFindingDetail(ctx, id)
	if err != nil || len(detail.Observations) != 4 || len(detail.Events) != 3 ||
		detail.Finding.SourceStatus != model.SourceStatusActive || !detail.Events[2].Timestamp.Equal(q.Start.Add(3*time.Hour)) {
		t.Fatalf("late observation should not change the latest transition: %+v err=%v", detail, err)
	}
	if _, err := db.WriteAuditedInvestigation(ctx, InvestigationChange{
		Action: "reopen", ID: c.ID, Revision: 2, Target: id, Evidence: evidence, Reason: "confirmed",
	}, InvestigationAccess{
		Anchor: id, DecisionID: strings.Repeat("a", 64), ActorDigest: strings.Repeat("b", 64),
		Recheck: func([]InvestigationMember) (time.Time, error) { return q.Start.Add(24 * time.Hour), nil },
	}); err != nil {
		t.Fatal(err)
	}
	closeCase(3, q.Start.Add(48*time.Hour))
	days, err := db.QuerySecurityTrends(ctx, q)
	if err != nil || len(days) != 3 || days[0].Closed != 1 || days[0].OnTime != 1 || days[0].MeanHours != 2 ||
		days[0].ObservedReopens != 1 || days[1].Open != 1 || days[1].Overdue != 1 || days[2].Open != 0 || days[2].Closed != 0 {
		t.Fatalf("expected backlog after reopen and only the first closure in SLA: days=%+v err=%v", days, err)
	}
	q.Start = q.Start.Add(24 * time.Hour)
	if days, err := db.QuerySecurityTrends(ctx, q); err != nil || len(days) != 2 || days[0].Open != 1 || days[1].Closed != 0 {
		t.Fatalf("first closure predates window: days=%+v err=%v", days, err)
	}
	// A plain update still cannot resume a closed case.
	if _, err := db.db.ExecContext(ctx, `INSERT INTO investigation_revisions
		SELECT case_id,5,json_set(body_json,'$.revision',5,'$.status','in_progress')
		FROM investigation_revisions WHERE case_id=? AND revision=4`, c.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := db.QuerySecurityTrends(ctx, q); err == nil {
		t.Fatal("accepted a closed-to-in-progress update without an explicit reopen")
	}
}
