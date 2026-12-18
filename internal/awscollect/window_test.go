package awscollect

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/awswire"
)

type readerFunc func(Request) (Page, error)

func (f readerFunc) ReadPage(_ context.Context, r Request) (Page, error) { return f(r) }

const runID = "906785ef-2492-408d-bd53-d927141e4d6a"

var scope = awswire.Scope{Partition: "aws", Account: "123456789012", Region: "us-east-1"}
var now = time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)

func fixture(t *testing.T, name string) string {
	t.Helper()
	body, err := os.ReadFile(filepath.Join("..", "adapter", "testdata", "aws", name+".json"))
	if err != nil {
		t.Fatal(err)
	}
	return string(body)
}

func TestFetchFollowsOnlyVerifiedContinuationAndMergesAcrossPages(t *testing.T) {
	for source, name := range map[string]string{ASFF: "asff-2018-10-08", OCSF: "ocsf-1.6.0", GuardDuty: "guardduty-2.0"} {
		t.Run(source, func(t *testing.T) {
			target := Target{Scope: scope, Source: source}
			if source == GuardDuty {
				target.DetectorID = strings.Repeat("a", 32)
			}
			body := fixture(t, name)
			req := Request{Target: target, From: now.Add(-Interval), Through: now}
			reader := readerFunc(func(r Request) (Page, error) {
				if r.Through != req.Through || r.From != req.From || r.Target != target {
					t.Fatalf("changed window %+v", r)
				}
				p := Page{Request: r, Body: []byte(body)}
				switch r.Token {
				case "":
					if source == GuardDuty {
						p.ListToken = "private-token"
					}
				case "private-token":
					p.Complete = true
					p.Body = []byte(strings.NewReplacer(`"NextToken": "private-token",`, "", "09:00:00", "08:30:00").Replace(body))
				default:
					t.Fatalf("wrong continuation %q", r.Token)
				}
				return p, nil
			})
			result, n, err := Fetch(t.Context(), reader, req, runID)
			if err != nil || n != 2 || len(result.Findings) != 1 || result.Findings[0].Evidence.ProviderUpdatedAt.Hour() != 9 {
				t.Fatalf("pages=%d findings=%+v error=%v", n, result.Findings, err)
			}
		})
	}
}

func TestFetchRejectsUnverifiedCoverageAndDropsEveryPrefix(t *testing.T) {
	req := Request{Target: Target{Scope: scope, Source: ASFF}, Through: now}
	body := fixture(t, "asff-2018-10-08")
	for _, tc := range []struct {
		name   string
		change func(*Page) error
		want   error
	}{
		{"cycle", func(p *Page) error { p.Body = []byte(body); p.Complete = false; return nil }, ErrQuarantine},
		{"missing attestation", func(p *Page) error { p.Complete = false; return nil }, ErrIncomplete},
		{"wrong target", func(p *Page) error { p.Request.Target.Account = "999999999999"; return nil }, ErrQuarantine},
		{"wrong scope in body", func(p *Page) error { p.Body = []byte(strings.ReplaceAll(body, scope.Region, "us-west-2")); return nil }, ErrQuarantine},
		{"time gap", func(p *Page) error { p.Request.Through = now.Add(-time.Minute); return nil }, ErrQuarantine},
		{"wrong continuation", func(p *Page) error { p.Request.Token = ""; return nil }, ErrQuarantine},
		{"erroneous empty", func(p *Page) error { p.Body = []byte(`{"Findings":[],"Error":"private-error"}`); return nil }, ErrQuarantine},
		{"conflicting marker", func(p *Page) error { p.Body = []byte(body); return nil }, ErrQuarantine},
		{"future", func(p *Page) error {
			p.Body = []byte(strings.NewReplacer(`"NextToken": "private-token",`, "", "09:00:00", "13:00:00").Replace(body))
			return nil
		}, ErrQuarantine},
		{"raw error", func(*Page) error { return errors.New("private-error") }, ErrRead},
		{"rate limit", func(*Page) error { return fmt.Errorf("private-error: %w", ErrRateLimited) }, ErrRateLimited},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reader := readerFunc(func(r Request) (Page, error) {
				if r.Token == "" {
					return Page{Request: r, Body: []byte(body)}, nil
				}
				p := Page{Request: r, Body: []byte(`{"Findings":[]}`), Complete: true}
				err := tc.change(&p)
				return p, err
			})
			got, _, err := Fetch(t.Context(), reader, req, runID)
			if !errors.Is(err, tc.want) || len(got.Findings) != 0 || strings.Contains(err.Error(), "private-") {
				t.Fatalf("%s: want %v, got %v %v", tc.name, tc.want, got, err)
			}
		})
	}
}

func TestFetchPageBudget(t *testing.T) {
	i := 0
	reader := readerFunc(func(r Request) (Page, error) {
		i++
		return Page{Request: r, Body: []byte(fmt.Sprintf(`{"Findings":[],"NextToken":"%d"}`, i))}, nil
	})
	req := Request{Target: Target{Scope: scope, Source: OCSF}, Through: now}
	_, n, err := Fetch(t.Context(), reader, req, runID)
	if !errors.Is(err, ErrIncomplete) || n != 16 || i != 16 {
		t.Fatalf("n=%d calls=%d err=%v", n, i, err)
	}
}

func TestEventRejectsMismatchedOrAmbiguousDelivery(t *testing.T) {
	target := Target{Scope: scope, Source: GuardDuty, DetectorID: strings.Repeat("a", 32)}
	fixtureBody := fixture(t, "guardduty-2.0")
	detail := fixtureBody[strings.Index(fixtureBody, "[")+1 : strings.LastIndex(fixtureBody, "]")]
	valid := `{"version":"0","id":"` + runID + `","source":"aws.guardduty","detail-type":"GuardDuty Finding","account":"123456789012","region":"us-east-1","resources":[],"time":"2026-12-07T09:10:00Z","detail":` + detail + `}`
	if _, err := ParseEvent(target, []byte(valid), now, runID); err != nil {
		t.Fatal(err)
	}
	for _, change := range [][2]string{
		{"aws.guardduty", "aws.securityhub"}, {"GuardDuty Finding", "other"},
		{scope.Account, "000000000000"}, {scope.Region, "us-west-2"},
		{`"accountId": "123456789012"`, `"accountId":"000000000000"`},
		{`"region": "us-east-1"`, `"region":"us-west-2"`},
		{`"region":"us-east-1"`, `"REGION":"other","region":"us-east-1"`},
		{runID, "not-an-id"}, {"09:10:00", "13:00:00"}, {target.DetectorID, strings.Repeat("c", 32)},
		{`"resources":[]`, `"resources":["private-arn"]`}, {"private-title", strings.Repeat("x", 256<<10)},
	} {
		body := strings.Replace(valid, change[0], change[1], 1)
		if _, err := ParseEvent(target, []byte(body), now, runID); !errors.Is(err, ErrQuarantine) {
			t.Errorf("expected quarantine changing %q, got %v", change[0], err)
		}
	}
}
