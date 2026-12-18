package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/awscollect"
	"github.com/g-kari/dependabot-alert-notice/internal/awswire"
	"github.com/g-kari/dependabot-alert-notice/internal/model"
)

var awsEast = awscollect.Target{Scope: awswire.Scope{Partition: "aws", Account: "123456789012", Region: "us-east-1"}, Source: awscollect.ASFF}
var awsStart = time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)

type awsReader func(awscollect.Request) (awscollect.Page, error)

func (f awsReader) ReadPage(_ context.Context, r awscollect.Request) (awscollect.Page, error) {
	return f(r)
}

func openAWSStore(t *testing.T, path string) *Store {
	t.Helper()
	s, err := NewWithPath(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func awsFixturePage(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "adapter", "testdata", "aws", "asff-2018-10-08.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"CreatedAt"`) || !strings.Contains(string(b), `"GeneratorId"`) {
		t.Fatal("incomplete synthetic ASFF")
	}
	return strings.Replace(string(b), `"NextToken": "private-token",`, "", 1)
}

func awsEvent(t *testing.T, id int, page string) []byte {
	t.Helper()
	var data struct{ Findings []json.RawMessage }
	if err := json.Unmarshal([]byte(page), &data); err != nil {
		t.Fatal(err)
	}
	return fmt.Appendf(nil, `{"version":"0","source":"aws.securityhub","detail-type":"Security Hub Findings - Imported","id":"906785ef-2492-408d-bd53-%012d","account":"123456789012","region":"us-east-1","time":"2026-12-07T11:00:00Z","detail":{"findings":[%s]}}`, id, data.Findings[0])
}

func collectorForTest(t *testing.T, s *Store, at *time.Time, reader awsReader, targets ...awscollect.Target) *AWSCollector {
	t.Helper()
	if len(targets) == 0 {
		targets = []awscollect.Target{awsEast}
	}
	c, err := s.NewAWSCollector(t.Context(), AWSCollectionConfig{Enabled: true, Targets: targets, Reader: reader, Now: func() time.Time { return *at }})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func awsStatusAt(t *testing.T, s *Store, at time.Time) AWSCollectionStatus {
	t.Helper()
	page, err := s.QueryAWSCollectionStatus(t.Context(), at)
	if err != nil || len(page.Items) != 1 {
		t.Fatalf("status %+v err=%v", page, err)
	}
	return page.Items[0]
}

func awsFinding(t *testing.T, s *Store) model.Finding {
	t.Helper()
	got, err := s.QueryFindings(t.Context())
	if err != nil || len(got) != 1 {
		t.Fatalf("findings=%+v err=%v", got, err)
	}
	return got[0]
}

func TestAWSDisabledAndExplicitTargetsOnly(t *testing.T) {
	s := openAWSStore(t, filepath.Join(t.TempDir(), "aws.db"))
	cfg := AWSCollectionConfig{Targets: []awscollect.Target{awsEast}, Reader: awsReader(func(r awscollect.Request) (awscollect.Page, error) {
		t.Fatal("disabled reader called")
		return awscollect.Page{}, nil
	})}
	ctx := t.Context()
	c, err := s.NewAWSCollector(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Run(ctx); err != nil {
		t.Fatal(err)
	}
	if err := c.AcceptEvent(ctx, awsEast, awsEvent(t, 1, awsFixturePage(t))); !errors.Is(err, awscollect.ErrQuarantine) {
		t.Fatal(err)
	}
	cfg.Enabled = true
	cfg.Targets = append(cfg.Targets, awsEast)
	if _, err := s.NewAWSCollector(ctx, cfg); err == nil {
		t.Fatal("duplicate target accepted")
	}
	cfg.Targets[1].Source = "other"
	if _, err := s.NewAWSCollector(ctx, cfg); err == nil {
		t.Fatal("unselected source accepted")
	}
	page, err := s.QueryAWSCollectionStatus(ctx, awsStart)
	if err != nil || len(page.Items) != 0 {
		t.Fatalf("unexpected registration %+v %v", page, err)
	}
}

func TestAWSResumeFromLastCompleteScopeAndNeverCloseOnPartialOrEmpty(t *testing.T) {
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "aws.db")
	s := openAWSStore(t, path)
	at := awsStart
	active := awsFixturePage(t)
	resolved := strings.NewReplacer("09:00:00", "10:00:00", `"NEW"`, `"RESOLVED"`).Replace(active)
	late := strings.ReplaceAll(resolved, strings.Repeat("b", 32), strings.Repeat("c", 32))
	prefix := strings.Replace(resolved, `"Findings":`, `"NextToken":"private-token","Findings":`, 1)
	phase := 0
	var interrupt context.CancelFunc
	reader := awsReader(func(r awscollect.Request) (awscollect.Page, error) {
		if r.Through != at || r.Target != awsEast || phase == 0 && !r.From.IsZero() || phase > 0 && r.From != awsStart {
			t.Fatalf("unexpected cursor %+v in phase %d", r, phase)
		}
		p := awscollect.Page{Request: r, Body: []byte(active), Complete: true}
		switch phase {
		case 1, 2, 3, 4:
			if r.Token == "" {
				p.Body = []byte(prefix)
				p.Complete = false
				return p, nil
			}
			if r.Token != "private-token" {
				t.Fatalf("token %q", r.Token)
			}
			switch phase {
			case 1:
				return p, errors.New("private-provider-failure")
			case 2:
				p.Body = []byte(strings.Replace(late, "2026-12-07T08:00:00Z", "bad-created-clock", 1))
			case 3:
				p.Body = []byte(strings.Replace(late, "detector/aaaa", "detector/ffff", 1))
			case 4:
				interrupt()
			}
		case 5, 6:
			p.Body = []byte(`{"Findings":[]}`)
			p.Complete = phase == 6
		}
		return p, nil
	})
	c := collectorForTest(t, s, &at, reader)
	if got := awsStatusAt(t, s, at); got.State != "waiting" || got.Count != nil {
		t.Fatalf("initial %+v", got)
	}
	if err := c.Reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	initial := awsFinding(t, s)
	if initial.SourceStatus != model.SourceStatusActive {
		t.Fatal(initial)
	}
	if got := awsStatusAt(t, s, at); got.Through != at || got.Count == nil || *got.Count != 1 || got.NextCheck != at.Add(15*time.Minute) {
		t.Fatal(got)
	}
	for i, want := range []struct {
		state   string
		failure error
	}{
		{"partial", awscollect.ErrRead}, {"quarantined", awscollect.ErrQuarantine}, {"quarantined", awscollect.ErrQuarantine},
		{"running", context.Canceled}, {"partial", awscollect.ErrIncomplete}, {"success", nil},
	} {
		phase = i + 1
		at = at.Add(awscollect.Interval)
		attempt, cancel := context.WithCancel(ctx)
		interrupt = cancel
		err := c.Reconcile(attempt)
		cancel()
		if !errors.Is(err, want.failure) {
			t.Fatalf("phase %d: got %v, want %v", phase, err, want.failure)
		}
		if phase == 4 {
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
			s = openAWSStore(t, path)
			c = collectorForTest(t, s, &at, reader)
		}
		got := awsStatusAt(t, s, at)
		if got.State != want.state || awsFinding(t, s) != initial {
			t.Fatalf("phase %d changed existing finding or state: %+v", phase, got)
		}
		if want.failure != nil {
			if got.Count != nil || got.Through != awsStart || got.LastSuccess != awsStart || got.GapFrom != awsStart {
				t.Fatalf("phase %d certified gap %+v", phase, got)
			}
		} else if got.Count == nil || *got.Count != 0 || got.Through != at || !got.GapFrom.IsZero() {
			t.Fatal(got)
		}
	}
	if got := awsStatusAt(t, s, at.Add(awscollect.Interval)); got.State != "overdue" || got.Count != nil || got.GapFrom != at {
		t.Fatal(got)
	}
	if got := awsStatusAt(t, s, at.Add(-time.Second)); got.State != "future" || got.Count != nil {
		t.Fatal(got)
	}
	runs, err := s.QueryIngestRuns(ctx)
	if err != nil || len(runs) != 6 {
		t.Fatalf("runs=%+v err=%v", runs, err)
	}
	for _, run := range runs[1 : len(runs)-1] {
		if run.Coverage == "full" || strings.Contains(run.Error, "private-") || run.Cursor != awsStart.Format(time.RFC3339Nano) {
			t.Fatalf("bad partial receipt %+v", run)
		}
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, private := range []string{"private-", "arn:aws:", strings.Repeat("a", 32)} {
		if strings.Contains(string(data), private) {
			t.Fatalf("database retained %q", private)
		}
	}
}

func TestAWSIndependentCursorsRateLimitAndStoppingOneTarget(t *testing.T) {
	s := openAWSStore(t, filepath.Join(t.TempDir(), "aws.db"))
	at := awsStart
	west, other := awsEast, awsEast
	west.Region = "us-west-2"
	other.Account = "000000000000"
	calls := map[awscollect.Target]int{}
	cursor := map[awscollect.Target]time.Time{}
	reader := awsReader(func(r awscollect.Request) (awscollect.Page, error) {
		calls[r.Target]++
		if r.From != cursor[r.Target] {
			t.Fatalf("shared cursor %+v", r)
		}
		if r.Target == west && calls[west] == 1 {
			return awscollect.Page{}, awscollect.ErrRateLimited
		}
		cursor[r.Target] = at
		return awscollect.Page{Request: r, Body: []byte(`{"Findings":[]}`), Complete: true}, nil
	})
	c := collectorForTest(t, s, &at, reader, west, awsEast, other)
	if err := c.Reconcile(t.Context()); !errors.Is(err, awscollect.ErrRateLimited) {
		t.Fatal(err)
	}
	page, err := s.QueryAWSCollectionStatus(t.Context(), at)
	if err != nil || len(page.Items) != 3 {
		t.Fatalf("targets %+v %v", page, err)
	}
	for _, v := range page.Items {
		if v.Region == west.Region && (v.State != "rate_limited" || v.Count != nil) || v.Region != west.Region && v.State != "success" {
			t.Fatal(v)
		}
	}
	at = at.Add(time.Minute)
	if err := c.Reconcile(t.Context()); err != nil || calls[west] != 1 {
		t.Fatalf("ignored rate limit %+v %v", calls, err)
	}
	at = at.Add(awscollect.Interval)
	c = collectorForTest(t, s, &at, reader, west, other)
	if err := c.Reconcile(t.Context()); err != nil || calls[west] != 2 {
		t.Fatal(calls, err)
	}
	page, err = s.QueryAWSCollectionStatus(t.Context(), at)
	if err != nil || len(page.Items) != 3 {
		t.Fatal(page, err)
	}
	for _, v := range page.Items {
		if v.Scope == awsEast.Scope && (v.State != "overdue" || v.Count != nil || v.Through != cursor[awsEast]) {
			t.Fatalf("stopped target %+v", v)
		}
	}
}
