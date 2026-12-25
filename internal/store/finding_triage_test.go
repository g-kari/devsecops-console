package store

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/findingtriage"
	"github.com/g-kari/dependabot-alert-notice/internal/model"
	"github.com/g-kari/dependabot-alert-notice/internal/webauth"
)

func triageFixture(t *testing.T) (*Store, findingtriage.Command, FindingTriageAccess, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "triage.sqlite")
	s, err := NewWithPath(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	if !s.SaveObserved(phase0Record()) {
		t.Fatal("seed approved alert")
	}
	fs, err := s.QueryFindings(t.Context())
	if err != nil || len(fs) != 1 {
		t.Fatalf("seed finding = %v, %v", fs, err)
	}
	f := fs[0]
	now := time.Date(2026, 12, 18, 4, 0, 0, 1, time.UTC)
	scope := "asset:" + f.AssetID
	p, err := webauth.NewPolicy("issuer", []webauth.Grant{
		{Subject: "analyst", Scope: scope, Role: webauth.Analyst},
		{Subject: "other", Scope: scope, Role: webauth.Admin},
		{Subject: "read", Scope: scope, Role: webauth.Viewer},
	})
	if err != nil {
		t.Fatal(err)
	}
	access := FindingTriageAccess{
		DecisionID: strings.Repeat("a", 64),
		Principal:  webauth.SessionSnapshot{Provider: webauth.Provider, Issuer: "issuer", Subject: "analyst", AuthenticatedAt: now, ExpiresAt: now.Add(time.Hour)},
		Recheck:    func(string) (*webauth.Policy, time.Time, error) { return p, now, nil },
	}
	cmd := findingtriage.Command{ID: "cmd1", FindingID: f.ID, Owner: "team-a", Reason: "investigate", To: model.TriageStatusTriaged}
	return s, cmd, access, path
}

func TestFindingTriagePreservesSourceApprovalAndOriginalReceipt(t *testing.T) {
	s, cmd, a, _ := triageFixture(t)
	ctx := t.Context()
	before, err := s.GetFindingDetail(ctx, cmd.FindingID)
	if err != nil {
		t.Fatal(err)
	}
	scope := "asset:" + before.Asset.ID
	first, err := s.WriteFindingTriage(ctx, cmd, a)
	if err != nil || first.NewRevision != 1 {
		t.Fatalf("first=%+v err=%v", first, err)
	}
	for _, subject := range []string{"read", "other"} {
		retry := a
		retry.Principal.Subject = subject
		want := findingtriage.ErrUnauthorized
		if subject == "other" {
			want = findingtriage.ErrIdempotencyConflict
		}
		if _, err := s.WriteFindingTriage(ctx, cmd, retry); !errors.Is(err, want) {
			t.Fatalf("%s replay=%v want %v", subject, err, want)
		}
	}
	closeCmd := cmd
	closeCmd.ID, closeCmd.ExpectedRevision, closeCmd.Owner = "close", 1, "team-b"
	closeCmd.To, closeCmd.Reason, closeCmd.EvidenceRef = model.TriageStatusClosed, "checked deployment", "T-22"
	a.DecisionID = strings.Repeat("b", 64)
	if _, err := s.WriteFindingTriage(ctx, closeCmd, a); err != nil {
		t.Fatal(err)
	}
	replay, err := s.WriteFindingTriage(ctx, cmd, a)
	if err != nil || replay != first {
		t.Fatalf("replay=%+v want %+v, err=%v", replay, first, err)
	}
	after, err := s.GetFindingDetail(ctx, cmd.FindingID)
	if err != nil {
		t.Fatal(err)
	}
	before.Finding.TriageStatus = model.TriageStatusClosed
	if !reflect.DeepEqual(before.Finding, after.Finding) || !reflect.DeepEqual(before.Observations, after.Observations) || len(after.Events) != len(before.Events)+2 {
		t.Fatal("triage changed native evidence or lost/duplicated audit")
	}
	legacy, err := s.Get(1)
	if err != nil || legacy.State != model.AlertStateApproved || legacy.Evaluation == nil || legacy.Evaluation.Recommendation != "approve" || legacy.SlackMessageTS != "slack-7" || legacy.ResolvedAt != nil {
		t.Fatalf("legacy changed = %+v, err=%v", legacy, err)
	}
	history, err := s.FindingTriageHistory(ctx, cmd.FindingID, scope, 0)
	if err != nil || len(history.Entries) != 2 {
		t.Fatalf("history=%+v err=%v", history, err)
	}
	e := history.Entries[0]
	wantActor := fmt.Sprintf("web:%x", sha256.Sum256([]byte("issuer\x00analyst")))
	if e.DecisionID != a.DecisionID || e.Actor != wantActor || e.From != cmd.To || e.To != closeCmd.To ||
		e.Revision != 2 || e.Owner != "team-b" || e.Reason != closeCmd.Reason || e.EvidenceRef != "T-22" || !e.At.Equal(first.AppliedAt) {
		t.Fatalf("closure audit=%+v", e)
	}
	older, err := s.FindingTriageHistory(ctx, cmd.FindingID, scope, 2)
	if err != nil || len(older.Entries) != 1 || older.Revision != 2 || older.Entries[0].Owner != "team-a" {
		t.Fatalf("older page=%+v err=%v", older, err)
	}
	for _, query := range []string{"UPDATE finding_triage_revisions SET owner='other'", "DELETE FROM finding_triage_revisions"} {
		if _, err := s.db.Exec(query); err == nil {
			t.Fatalf("history permitted %s", query)
		}
	}
	if _, err := s.ResolveMissingAlerts(ctx, "org", "api", nil, time.Now().UTC().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	updated, err := s.GetFindingDetail(ctx, cmd.FindingID)
	if err != nil || updated.Finding.SourceStatus != model.SourceStatusResolved || updated.Finding.TriageStatus != model.TriageStatusClosed {
		t.Fatalf("reingested=%+v err=%v", updated.Finding, err)
	}
}

func TestFindingTriageRestartsAndBindsKeysAcrossFindings(t *testing.T) {
	s, cmd, a, path := triageFixture(t)
	ctx := t.Context()
	other := phase0Record()
	other.Alert.Number++
	if !s.SaveObserved(other) {
		t.Fatal("seed another finding on the same asset")
	}
	original, err := s.WriteFindingTriage(ctx, cmd, a)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := NewWithPath(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = reopened.Close() })
	a.DecisionID = strings.Repeat("c", 64)
	if retry, err := reopened.WriteFindingTriage(ctx, cmd, a); err != nil || retry != original {
		t.Fatalf("replay after restart = %+v, %v, want %+v", retry, err, original)
	}
	fs, err := reopened.QueryFindings(ctx)
	if err != nil || len(fs) != 2 {
		t.Fatalf("reloaded findings = %+v, %v", fs, err)
	}
	for _, f := range fs {
		if f.ID == cmd.FindingID {
			continue
		}
		cmd.FindingID = f.ID
		if _, err := reopened.WriteFindingTriage(ctx, cmd, a); !errors.Is(err, findingtriage.ErrIdempotencyConflict) {
			t.Fatalf("reuse key on %s = %v, want conflict", f.ID, err)
		}
		return
	}
	t.Fatal("missing second finding")
}

func TestFindingTriageRollback(t *testing.T) {
	for _, stage := range []string{"events", "finding_triage_revisions", "revocation", "missing recheck", "unknown policy", "missing receipt table", "inconsistent snapshot"} {
		t.Run(stage, func(t *testing.T) {
			s, cmd, a, _ := triageFixture(t)
			ctx := t.Context()
			var setup string
			switch stage {
			case "revocation":
				orig, calls := a.Recheck, 0
				a.Recheck = func(scope string) (*webauth.Policy, time.Time, error) {
					calls++
					if calls == 2 {
						return nil, time.Time{}, findingtriage.ErrUnauthorized
					}
					return orig(scope)
				}
			case "missing recheck":
				a.Recheck = nil
			case "unknown policy":
				a.Recheck = func(string) (*webauth.Policy, time.Time, error) { return nil, time.Now(), nil }
			case "missing receipt table":
				setup = "DROP TABLE finding_triage_revisions"
			case "inconsistent snapshot":
				setup = "UPDATE findings SET triage_status='closed'"
			default:
				setup = "CREATE TRIGGER fail_write BEFORE INSERT ON " + stage + " BEGIN SELECT RAISE(IGNORE); END"
			}
			if setup != "" {
				if _, err := s.db.Exec(setup); err != nil {
					t.Fatal(err)
				}
			}
			if result, err := s.WriteFindingTriage(ctx, cmd, a); err == nil || result != (findingtriage.Receipt{}) {
				t.Fatalf("unexpected result=%+v err=%v", result, err)
			}
			fs, err := s.QueryFindings(ctx)
			if err != nil || fs[0].TriageStatus != model.TriageStatusNew {
				t.Fatalf("finding leaked decision=%+v %v", fs, err)
			}
			events, err := s.QueryEvents(ctx, cmd.FindingID)
			if err != nil || len(events) != 1 {
				t.Fatalf("audit escaped failure: %+v %v", events, err)
			}
			if stage != "missing receipt table" {
				var n int
				if err := s.db.QueryRow("SELECT count(*) FROM finding_triage_revisions").Scan(&n); err != nil || n != 0 {
					t.Fatalf("receipts after failure=%d %v", n, err)
				}
			}
		})
	}
}

func TestFindingTriageConcurrentWriters(t *testing.T) {
	for _, same := range []bool{true, false} {
		s, cmd, a, _ := triageFixture(t)
		var wg sync.WaitGroup
		const writers = 8
		results := make(chan error, writers)
		for i := range writers {
			wg.Go(func() {
				c, access := cmd, a
				access.DecisionID = fmt.Sprintf("%064x", i)
				if !same {
					c.ID = fmt.Sprintf("unique-%d", i)
				}
				_, err := s.WriteFindingTriage(t.Context(), c, access)
				results <- err
			})
		}
		wg.Wait()
		close(results)
		success := 0
		for err := range results {
			if err == nil {
				success++
			} else if !errors.Is(err, findingtriage.ErrStaleRevision) {
				t.Fatal(err)
			}
		}
		if (same && success != writers) || (!same && success != 1) {
			t.Fatalf("same key=%t, successes=%d", same, success)
		}
		events, err := s.QueryEvents(t.Context(), cmd.FindingID)
		if err != nil || len(events) != 2 {
			t.Fatalf("expected one new event, got %+v %v", events, err)
		}
	}
}
