package linear

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
)

const (
	testActor = "00000000-0000-4000-8000-000000000001"
	testTeam  = "00000000-0000-4000-8000-000000000002"
	testIssue = "00000000-0000-4000-8000-000000000003"
)

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func reply(code int, body string) *http.Response {
	return &http.Response{StatusCode: code, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body))}
}

func TestLinearIssueGraphQL(t *testing.T) {
	c, err := New("example-key")
	if err != nil {
		t.Fatal(err)
	}
	record := fmt.Sprintf(`{"id":%q,"identifier":"DEV-42","url":"https://linear.app/demo/issue/DEV-42/title","state":{"name":"In Progress"},"team":{"id":%q,"key":"DEV"}}`, testIssue, testTeam)
	requests := 0
	c.http.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
		requests++
		defer func() { _ = r.Body.Close() }()
		if r.Method != "POST" || r.URL.String() != endpoint || r.Header.Get("Authorization") != "example-key" || r.Header.Get("Content-Type") != "application/json" {
			t.Fatal("unexpected request")
		}
		var op struct {
			Query     string
			Variables struct {
				ID    string
				Input map[string]string
			}
		}
		if err := json.NewDecoder(r.Body).Decode(&op); err != nil {
			t.Fatal(err)
		}
		switch {
		case strings.Contains(op.Query, "query Destination") && op.Variables.ID == testTeam:
			return reply(200, fmt.Sprintf(`{"data":{"viewer":{"id":%q},"team":{"id":%q,"key":"DEV"}}}`, testActor, testTeam)), nil
		case strings.Contains(op.Query, "query Lookup") && op.Variables.ID == "DEV-42":
			return reply(200, fmt.Sprintf(`{"data":{"viewer":{"id":%q},"issue":%s}}`, testActor, record)), nil
		case strings.Contains(op.Query, "mutation Create"):
			in := op.Variables.Input
			if len(in) != 4 || in["teamId"] != testTeam || in["id"] != testIssue || in["title"] != "custom title" || in["description"] != "check" || strings.Contains(op.Query, "custom title") {
				t.Fatalf("unexpected input: %#v", in)
			}
			return reply(200, fmt.Sprintf(`{"data":{"issueCreate":{"success":true,"issue":%s}}}`, record)), nil
		}
		t.Fatal("unexpected operation")
		return nil, nil
	})
	ctx := context.Background()
	if actor, team, err := c.Destination(ctx, testTeam); err != nil || actor != testActor || team.Key != "DEV" {
		t.Fatalf("destination: %v %v %v", actor, team, err)
	}
	actor, issue, err := c.Lookup(ctx, testTeam, "DEV-42")
	if err != nil || actor != testActor || issue.Link() != "https://linear.app/demo/issue/DEV-42" {
		t.Fatalf("lookup: %+v %v", issue, err)
	}
	created, err := c.Create(ctx, testTeam, testIssue, "custom title", "check")
	if err != nil || created != issue || requests != 3 {
		t.Fatalf("create: %+v %d %v", created, requests, err)
	}
	for _, bad := range []string{"https://linear.app.evil.invalid/demo/issue/DEV-42", "https://other@linear.app/demo/issue/DEV-42", "https://linear.app/demo/issue/DEV-43", "http://linear.app/demo/issue/DEV-42", "https://linear.app/../issue/DEV-42"} {
		issue.URL = bad
		if issue.Link() != "" {
			t.Errorf("accepted %s", bad)
		}
	}
}

func TestLinearRejectsPartialErrorsAndRedirects(t *testing.T) {
	if _, err := New(""); err == nil {
		t.Fatal("missing token accepted")
	}
	for _, tc := range []struct {
		status int
		body   string
	}{
		{307, "private"},
		{429, "private"},
		{200, `{"errors":[{"message":"private"}],"data":{"viewer":{"id":"` + testActor + `"},"team":{"id":"` + testTeam + `","key":"DEV"}}}`},
		{200, strings.Repeat(" ", 70000)},
		{200, "not JSON"},
		{200, `{"data":{"issueCreate":{"success":false}}}`},
	} {
		c, err := New("example-key")
		if err != nil {
			t.Fatal(err)
		}
		requests := 0
		c.http.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
			requests++
			defer func() { _ = r.Body.Close() }()
			res := reply(tc.status, tc.body)
			res.Header.Set("Location", "https://other.invalid/")
			return res, nil
		})
		_, _, err = c.Destination(context.Background(), testTeam)
		if err == nil || strings.Contains(err.Error(), "private") || strings.Contains(err.Error(), "example-key") || requests != 1 {
			t.Fatalf("status %d: err=%v requests=%d", tc.status, err, requests)
		}
		if _, err := c.Create(context.Background(), testTeam, testIssue, "Title", "body"); err == nil || requests != 2 {
			t.Fatal("unexpected mutation success or retry")
		}
	}
}
