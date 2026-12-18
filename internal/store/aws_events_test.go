package store

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/adapter"
	"github.com/g-kari/dependabot-alert-notice/internal/awscollect"
	"github.com/g-kari/dependabot-alert-notice/internal/model"
)

func TestAWSASFFTypeTiesMatchBatchAcrossWindowsAndDeliveries(t *testing.T) {
	base := awsFixturePage(t)
	edit := strings.Replace(base, "TTPs/Initial Access/UnauthorizedAccess:EC2-SSHBruteForce", "Unusual Behaviors/Alternate", 1)
	resolved := strings.Replace(base, `"NEW"`, `"RESOLVED"`, 1)
	opts := adapter.AWSOptions{Scope: awsEast.Scope, ObservedAt: awsStart, RunID: "906785ef-2492-408d-bd53-000000000001"}
	for _, tc := range []struct {
		name          string
		first, second string
		events        bool
	}{
		{"api", base, edit, false}, {"api reversed", edit, base, false},
		{"event", base, edit, true}, {"event reversed", edit, base, true},
		{"api reopened", resolved, edit, false}, {"api reopened reversed", edit, resolved, false},
		{"event reopened", resolved, edit, true}, {"event reopened reversed", edit, resolved, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			batch, err := adapter.ParseASFF([][]byte{[]byte(tc.first), []byte(tc.second)}, opts)
			if err != nil || len(batch.Findings) != 1 || !batch.Findings[0].Evidence.TypeAmbiguous {
				t.Fatalf("invalid reference batch: %+v err=%v", batch, err)
			}
			want := batch.Versions()[0]
			wantStatus := model.SourceStatusActive
			if tc.first == resolved || tc.second == resolved {
				wantStatus = model.SourceStatusUnknown
			}
			ctx := t.Context()
			s := openAWSStore(t, filepath.Join(t.TempDir(), "aws.db"))
			at := awsStart
			page := tc.first
			c := collectorForTest(t, s, &at, func(r awscollect.Request) (awscollect.Page, error) {
				return awscollect.Page{Request: r, Body: []byte(page), Complete: true}, nil
			})
			head := func() adapter.AWSVersion {
				t.Helper()
				var raw string
				if err := s.db.QueryRowContext(ctx, `SELECT body_json FROM aws_finding_heads WHERE source=? AND native_key=?`, want.Source, want.Key).Scan(&raw); err != nil {
					t.Fatal(err)
				}
				var got adapter.AWSVersion
				if err := json.Unmarshal([]byte(raw), &got); err != nil {
					t.Fatal(err)
				}
				return got
			}
			for i, input := range []string{tc.first, tc.second, tc.first} {
				page = input
				if tc.events {
					if err := c.AcceptEvent(ctx, awsEast, awsEvent(t, i+1, input)); err != nil {
						t.Fatalf("delivery %d: %v", i, err)
					}
				} else {
					if err := c.Reconcile(ctx); err != nil {
						t.Fatalf("window %d: %v", i, err)
					}
					if state := awsStatusAt(t, s, at); state.State != "success" || state.Through != at {
						t.Fatal(state)
					}
				}
				if i > 0 {
					if got := head(); !reflect.DeepEqual(got, want) {
						t.Fatalf("step %d: got %+v, want %+v", i, got, want)
					}
					if got := awsFinding(t, s).SourceStatus; got != wantStatus {
						t.Fatalf("step %d: source status = %s, want %s", i, got, wantStatus)
					}
				} else if tc.first == resolved && awsFinding(t, s).SourceStatus != model.SourceStatusResolved {
					t.Fatal("expected initially resolved finding")
				}
				at = at.Add(awscollect.Interval)
			}
			if tc.events {
				if err := c.AcceptEvent(ctx, awsEast, awsEvent(t, 2, tc.second)); err != nil {
					t.Fatal(err)
				}
				if obs, err := s.QueryObservations(ctx, awsFinding(t, s).ID); err != nil || len(obs) != 2 {
					t.Fatalf("replay or ambiguity change: observations=%d err=%v", len(obs), err)
				}
			}
			page = strings.Replace(edit, "09:00:00", "10:00:00", 1)
			if err := c.Reconcile(ctx); err != nil {
				t.Fatal(err)
			}
			newer := head()
			if newer.Evidence.TypeKey == "" || newer.Evidence.TypeAmbiguous || newer.Evidence.StatusAmbiguous ||
				!newer.Evidence.ProviderUpdatedAt.After(want.Evidence.ProviderUpdatedAt) || awsFinding(t, s).SourceStatus != model.SourceStatusActive {
				t.Fatalf("new version blocked: %+v", newer)
			}
			if err := c.AcceptEvent(ctx, awsEast, awsEvent(t, 4, resolved)); err != nil {
				t.Fatal(err)
			}
			if got := head(); !reflect.DeepEqual(got, newer) {
				t.Fatalf("late delivery changed newer evidence: %+v", got)
			}
		})
	}
}

func TestAWSEventReplayAndLateResolutionConvergeWithMissingEventBackfill(t *testing.T) {
	ctx := t.Context()
	active := awsFixturePage(t)
	old := strings.NewReplacer("09:00:00", "08:15:00", `"NEW"`, `"RESOLVED"`).Replace(active)
	updated := strings.NewReplacer("09:00:00", "10:00:00", "HIGH", "CRITICAL").Replace(active)
	events := [][]byte{awsEvent(t, 1, old), awsEvent(t, 2, active), awsEvent(t, 3, updated)}
	for _, order := range [][]int{{0, 1, 2, 2}, {2, 1, 0, 1}, {1, 0}, {}} {
		path := filepath.Join(t.TempDir(), "aws.db")
		s := openAWSStore(t, path)
		at := awsStart
		reader := awsReader(func(r awscollect.Request) (awscollect.Page, error) {
			if !r.From.IsZero() {
				t.Fatalf("event moved cursor %+v", r)
			}
			return awscollect.Page{Request: r, Body: []byte(updated), Complete: true}, nil
		})
		c := collectorForTest(t, s, &at, reader)
		for _, i := range order {
			if err := c.AcceptEvent(ctx, awsEast, events[i]); err != nil {
				t.Fatal(err)
			}
		}
		if len(order) > 0 && awsFinding(t, s).SourceStatus != model.SourceStatusActive {
			t.Fatalf("late resolution changed status for %v", order)
		}
		if before := awsStatusAt(t, s, at); before.State != "waiting" || before.Count != nil || !before.Through.IsZero() {
			t.Fatal(before)
		}
		at = at.Add(awscollect.Interval)
		if err := c.Reconcile(ctx); err != nil {
			t.Fatal(err)
		}
		if err := c.AcceptEvent(ctx, awsEast, events[2]); err != nil {
			t.Fatal(err)
		}
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
		s = openAWSStore(t, path)
		c = collectorForTest(t, s, &at, reader)
		runs, err := s.QueryIngestRuns(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if err := c.AcceptEvent(ctx, awsEast, events[2]); err != nil {
			t.Fatal(err)
		}
		if err := c.AcceptEvent(ctx, awsEast, awsEvent(t, 3, old)); !errors.Is(err, awscollect.ErrQuarantine) {
			t.Fatalf("event ID reuse accepted: %v", err)
		}
		after, err := s.QueryIngestRuns(ctx)
		if err != nil || len(after) != len(runs) {
			t.Fatalf("replay added receipt: %d -> %d err=%v", len(runs), len(after), err)
		}
		found := awsFinding(t, s)
		beforeObs, err := s.QueryObservations(ctx, found.ID)
		if err != nil {
			t.Fatal(err)
		}
		// New delivery IDs for already known and older provider versions.
		at = at.Add(time.Minute)
		for _, body := range [][]byte{awsEvent(t, 4, old), awsEvent(t, 5, updated)} {
			if err := c.AcceptEvent(ctx, awsEast, body); err != nil {
				t.Fatal(err)
			}
		}
		afterObs, err := s.QueryObservations(ctx, found.ID)
		if err != nil || len(afterObs) != len(beforeObs) || len(beforeObs) == 0 {
			t.Fatalf("extra observation for %v: %d -> %d %v", order, len(beforeObs), len(afterObs), err)
		}
		if found != awsFinding(t, s) || found.Severity != "critical" || found.SourceStatus != "active" || found.TriageStatus != "new" {
			t.Fatalf("failed to converge for %v: %+v", order, found)
		}
	}
}

func TestAWSInFlightEventAndSupersededWindowCannotRegress(t *testing.T) {
	ctx := t.Context()
	s := openAWSStore(t, filepath.Join(t.TempDir(), "aws.db"))
	at := awsStart
	active := awsFixturePage(t)
	old := strings.NewReplacer("09:00:00", "08:15:00", `"NEW"`, `"RESOLVED"`).Replace(active)
	var c *AWSCollector
	c = collectorForTest(t, s, &at, func(r awscollect.Request) (awscollect.Page, error) {
		at = at.Add(time.Minute)
		if err := c.AcceptEvent(ctx, awsEast, awsEvent(t, 1, active)); err != nil {
			t.Fatal(err)
		}
		return awscollect.Page{Request: r, Body: []byte(old), Complete: true}, nil
	})
	if err := c.Reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	got := awsStatusAt(t, s, at)
	if awsFinding(t, s).SourceStatus != "active" || got.Through != awsStart || got.LastSuccess != at || got.LastEvent != at {
		t.Fatal(got)
	}
	at = at.Add(awscollect.Interval)
	inner := collectorForTest(t, s, &at, func(r awscollect.Request) (awscollect.Page, error) {
		return awscollect.Page{Request: r, Body: []byte(active), Complete: true}, nil
	})
	outer := collectorForTest(t, s, &at, func(r awscollect.Request) (awscollect.Page, error) {
		at = at.Add(time.Second)
		if err := inner.Reconcile(ctx); err != nil {
			t.Fatal(err)
		}
		return awscollect.Page{Request: r, Body: []byte(`{"Findings":[]}`), Complete: true}, nil
	})
	if err := outer.Reconcile(ctx); !errors.Is(err, ErrIngestConflict) {
		t.Fatalf("stale request committed: %v", err)
	}
	got = awsStatusAt(t, s, at)
	if got.Through != at || got.Count == nil || *got.Count != 1 {
		t.Fatal(got)
	}
}

func TestAWSAtomicReceiptsTiesAndMultiAssetHistory(t *testing.T) {
	ctx := t.Context()
	s := openAWSStore(t, filepath.Join(t.TempDir(), "aws.db"))
	at := awsStart
	page := strings.Replace(awsFixturePage(t), `"Resources": [`, `"Resources": [{"Type":"AwsEc2Instance","Id":"arn:aws:ec2:us-east-1:123456789012:instance/i-0123456789abcdef1"},`, 1)
	c := collectorForTest(t, s, &at, func(r awscollect.Request) (awscollect.Page, error) {
		return awscollect.Page{Request: r, Body: []byte(page), Complete: true}, nil
	})
	exec := func(sql string) {
		t.Helper()
		if _, err := s.db.ExecContext(ctx, sql); err != nil {
			t.Fatal(err)
		}
	}
	exec(`CREATE TRIGGER reject_event BEFORE INSERT ON aws_event_receipts BEGIN SELECT RAISE(ABORT,'rollback event'); END`)
	event := awsEvent(t, 1, page)
	if err := c.AcceptEvent(ctx, awsEast, event); err == nil {
		t.Fatal("failed event acknowledged")
	}
	exec(`DROP TRIGGER reject_event`)
	exec(`CREATE TRIGGER reject_window BEFORE UPDATE ON aws_collection_state WHEN json_extract(NEW.body_json,'$.State')='success' BEGIN SELECT RAISE(ABORT,'rollback checkpoint'); END`)
	if err := c.Reconcile(ctx); err == nil {
		t.Fatal("failed window acknowledged")
	}
	exec(`DROP TRIGGER reject_window`)
	for _, table := range []string{"ingest_runs", "findings", "observations", "aws_finding_heads", "aws_event_receipts"} {
		var n int
		if err := s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM "+table).Scan(&n); err != nil || n != 0 {
			t.Fatalf("partial %s rows=%d err=%v", table, n, err)
		}
	}
	if state := awsStatusAt(t, s, at); !state.Through.IsZero() || state.Count != nil {
		t.Fatal(state)
	}
	if err := c.AcceptEvent(ctx, awsEast, event); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		body string
		want model.SourceStatus
	}{
		{strings.Replace(page, `"NEW"`, `"RESOLVED"`, 1), model.SourceStatusUnknown},
		{page, model.SourceStatusUnknown},
		{strings.Replace(page, "09:00:00", "10:00:00", 1), model.SourceStatusActive},
	} {
		page = tc.body
		at = at.Add(awscollect.Interval)
		if err := c.Reconcile(ctx); err != nil {
			t.Fatal(err)
		}
		state := awsStatusAt(t, s, at)
		if state.Count == nil || *state.Count != 1 {
			t.Fatalf("asset expansion inflated count %+v", state)
		}
		findings, err := s.QueryFindings(ctx)
		if err != nil || len(findings) != 2 {
			t.Fatalf("findings=%+v err=%v", findings, err)
		}
		for _, f := range findings {
			obs, err := s.QueryObservations(ctx, f.ID)
			if err != nil || len(obs) < 2 || f.SourceStatus != tc.want {
				t.Fatalf("finding=%+v observations=%d err=%v want=%s", f, len(obs), err, tc.want)
			}
		}
	}
	page = strings.Replace(page, "i-0123456789abcdef1", "i-0123456789abcdef2", 1)
	at = at.Add(awscollect.Interval)
	if err := c.Reconcile(ctx); !errors.Is(err, awscollect.ErrQuarantine) {
		t.Fatalf("conflicting asset set accepted: %v", err)
	}
	if state := awsStatusAt(t, s, at); state.State != "quarantined" || state.Through != at.Add(-awscollect.Interval) {
		t.Fatal(state)
	}
}

func TestAWSScheduledCollectionStopsOnCancellation(t *testing.T) {
	s := openAWSStore(t, filepath.Join(t.TempDir(), "aws.db"))
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	at := awsStart
	c := collectorForTest(t, s, &at, func(r awscollect.Request) (awscollect.Page, error) {
		cancel()
		return awscollect.Page{Request: r, Body: []byte(`{"Findings":[]}`), Complete: true}, nil
	})
	if err := c.Run(ctx); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if state := awsStatusAt(t, s, at); state.Count != nil || state.State != "running" {
		t.Fatal(state)
	}
}
