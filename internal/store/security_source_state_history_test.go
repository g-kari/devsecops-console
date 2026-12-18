package store

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/model"
)

func TestStoredSourceStateTransitionsAreDirectionalAndForwardOnly(t *testing.T) {
	s := New()
	t.Cleanup(func() { _ = s.Close() })
	ctx := context.Background()
	at := time.Date(2026, 12, 9, 1, 0, 0, 0, time.UTC)
	initial, items := codeScanningImportFixture(t, "open", at, 210)
	id := items[0].Finding.ID
	if _, err := s.ImportSecurityFindings(ctx, initial, items); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`UPDATE findings SET triage_status='closed',body_json=json_set(body_json,'$.triage_status','closed') WHERE id=?`, id); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`INSERT INTO events VALUES('old-history',?,'finding.source_status_changed','github_code_scanning','2026-12-08T01:00:00Z','old-a','old-b','{"id":"old-history","event_type":"finding.source_status_changed","timestamp":"2026-12-08T01:00:00Z"}')`, id); err != nil {
		t.Fatal(err)
	}
	runs := []struct {
		state    string
		offset   time.Duration
		sequence int
		empty    bool
	}{
		{"fixed", time.Hour, 211, false},
		{"open", 2 * time.Hour, 212, false},
		{"fixed", 2 * time.Hour, 213, false},        // equal timestamp, direction is ambiguous
		{"dismissed", 30 * time.Minute, 214, false}, // kept as observation, never counted as transition
		{"open", 3 * time.Hour, 215, true},          // incomplete collection does not close or reopen anything
	}
	type edge struct{ before, after, observation string }
	want := map[string]edge{}
	for _, in := range runs {
		run, items := codeScanningImportFixture(t, in.state, at.Add(in.offset), in.sequence)
		if in.empty {
			items = nil
		}
		if _, err := s.ImportSecurityFindings(ctx, run, items); err != nil {
			t.Fatal(err)
		}
		if got, err := s.ImportSecurityFindings(ctx, run, items); err != nil || !got.Replay {
			t.Fatalf("replay=%+v err=%v", got, err)
		}
		switch in.sequence {
		case 211:
			want[run.ID] = edge{"active", "resolved", items[0].Observation.ID}
		case 212:
			want[run.ID] = edge{"resolved", "active", items[0].Observation.ID}
		}
	}
	rows, err := s.db.Query(`SELECT id,
 COALESCE(json_extract(body_json,'$.previous_source_status'),''),
 COALESCE(json_extract(body_json,'$.next_source_status'),''),
 COALESCE(json_extract(body_json,'$.observation_id'),''),
 COALESCE(json_extract(body_json,'$.ingest_run_id'),'')
 FROM events WHERE entity_id=? ORDER BY rowid`, id)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	withDirection, withoutDirection := 0, 0
	for rows.Next() {
		var eid, before, after, obs, run string
		if err := rows.Scan(&eid, &before, &after, &obs, &run); err != nil {
			t.Fatal(err)
		}
		if run == "" {
			withoutDirection++
			if before != "" || after != "" || obs != "" {
				t.Fatalf("partial transition in %s", eid)
			}
			continue
		}
		withDirection++
		if w, ok := want[run]; !ok || w != (edge{before, after, obs}) {
			t.Fatalf("unexpected edge %v -> %v on %v", before, after, run)
		}
		delete(want, run)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if withDirection != 2 || withoutDirection != 3 || len(want) != 0 {
		t.Fatalf("directional=%d missing=%d absent_expected=%d", withDirection, withoutDirection, len(want))
	}
	findings, err := s.QueryFindings(ctx)
	if err != nil || len(findings) != 1 || findings[0].TriageStatus != model.TriageStatusClosed {
		t.Fatalf("local triage changed: %v %v", findings, err)
	}
	events, err := s.QueryEvents(ctx, id)
	if err != nil || len(events) != 5 {
		t.Fatalf("audit event cardinality changed: %d %v", len(events), err)
	}
	for _, event := range events {
		body, err := json.Marshal(event)
		if err != nil {
			t.Fatal(err)
		}
		var output map[string]json.RawMessage
		if err := json.Unmarshal(body, &output); err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{"previous_source_status", "next_source_status", "observation_id", "ingest_run_id"} {
			if _, ok := output[name]; ok {
				t.Fatalf("private field leaked to legacy audit DTO: %s", name)
			}
		}
	}
}
