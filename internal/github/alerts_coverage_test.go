package github

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/g-kari/dependabot-alert-notice/internal/config"
)

type coverageFixtureRunner struct {
	archived, denied bool
	alertCalls       []string
}

func (r *coverageFixtureRunner) Output(_ context.Context, args ...string) ([]byte, error) {
	switch {
	case len(args) >= 2 && args[0] == "api" && args[1] == "rate_limit":
		return []byte("5000\t2000000000"), nil
	case len(args) >= 5 && args[0] == "repo" && args[1] == "view" && args[4] == "isArchived":
		return fmt.Appendf(nil, "%t", r.archived), nil
	case len(args) == 3 && args[0] == "api" && strings.Contains(args[1], "/dependabot/alerts?"):
		r.alertCalls = append(r.alertCalls, args[1])
		if r.denied {
			return []byte("HTTP 403"), errors.New("synthetic access denied")
		}
		return []byte("[]"), nil
	default:
		return nil, fmt.Errorf("unexpected fixture request: %q", args)
	}
}

func TestFetchAlertsResultSeparatesSkippedRepositoryFromEmpty(t *testing.T) {
	for _, tc := range []struct {
		name, repo, minSeverity     string
		excludes                    []string
		archived, denied            bool
		complete, skipped, requests []string
	}{
		{name: "archived", repo: "api", archived: true, skipped: []string{"example/api"}},
		{name: "excluded", repo: "api", excludes: []string{" Api "}, skipped: []string{"example/api"}},
		{name: "empty but fetched", repo: "api", complete: []string{"example/api"}, requests: []string{"/repos/example/api/dependabot/alerts?state=open&per_page=100"}},
		{name: "low unfiltered", repo: "api", minSeverity: "low", complete: []string{"example/api"}, requests: []string{"/repos/example/api/dependabot/alerts?state=open&per_page=100"}},
		{name: "filtered", repo: "api", minSeverity: "high", requests: []string{"/repos/example/api/dependabot/alerts?state=open&per_page=100&severity=critical,high"}},
		{name: "denied", repo: "api", denied: true, requests: []string{"/repos/example/api/dependabot/alerts?state=open&per_page=100"}},
		{name: "owner only", requests: []string{"/orgs/example/dependabot/alerts?state=open&per_page=100"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			runner := &coverageFixtureRunner{archived: tc.archived, denied: tc.denied}
			client := &ghClient{cfg: &config.Config{FetchMinSeverity: tc.minSeverity}, runner: runner}
			target := config.Target{Owner: "example", Repo: tc.repo, Excludes: tc.excludes}
			result, err := client.FetchAlertsResult(t.Context(), target)
			if tc.denied {
				var skip *SkipError
				if !errors.As(err, &skip) {
					t.Fatalf("expected skipped source error, got %v", err)
				}
			} else if err != nil {
				t.Fatal(err)
			}
			if len(result.Alerts) != 0 || !reflect.DeepEqual(result.CompleteRepos, tc.complete) ||
				!reflect.DeepEqual(result.SkippedRepos, tc.skipped) {
				t.Errorf("result=%+v; want empty alerts, complete=%v, skipped=%v", result, tc.complete, tc.skipped)
			}
			if !reflect.DeepEqual(runner.alertCalls, tc.requests) {
				t.Errorf("alert reads=%v; want %v", runner.alertCalls, tc.requests)
			}
		})
	}
}
