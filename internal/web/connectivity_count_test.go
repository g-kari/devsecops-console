package web

import (
	"context"
	"errors"
	"strconv"
	"sync/atomic"
	"testing"

	"github.com/g-kari/dependabot-alert-notice/internal/config"
)

type connectivityCountRunner struct {
	repositoryList string
	outputs        map[string]string
	repoListCalls  *atomic.Int32
}

func (r connectivityCountRunner) Description() string { return "synthetic count fixture" }
func (r connectivityCountRunner) Identity(context.Context) (string, error) {
	return "example", nil
}

func (r connectivityCountRunner) Output(_ context.Context, args ...string) ([]byte, error) {
	if len(args) >= 2 && args[0] == "repo" && args[1] == "list" {
		if r.repoListCalls != nil {
			r.repoListCalls.Add(1)
		}
		return []byte(r.repositoryList), nil
	}
	if len(args) >= 2 && args[0] == "api" {
		if output, ok := r.outputs[args[1]]; ok {
			return []byte(output), nil
		}
	}
	return nil, errors.New("unexpected synthetic request")
}

func TestConnectivityTargetCountsAreStrictNonnegativeIntegers(t *testing.T) {
	const repoEndpoint = "/repos/example/sample/dependabot/alerts?state=open"
	const orgEndpoint = "/orgs/example/dependabot/alerts?state=open"
	maxInt := int(^uint(0) >> 1)
	cases := []struct {
		name   string
		output string
		wantOK bool
		count  int
	}{
		{"zero", "0\n", true, 0},
		{"whitespace", " 42\t\n", true, 42},
		{"maximum", strconv.Itoa(maxInt), true, maxInt},
		{"empty", "", false, 0},
		{"blank", " \t\n", false, 0},
		{"letters", "not a count", false, 0},
		{"suffix", "7invalid", false, 0},
		{"second value", "7\n1", false, 0},
		{"negative", "-1", false, 0},
		{"plus", "+1", false, 0},
		{"fraction", "1.5", false, 0},
		{"overflow", strconv.Itoa(maxInt) + "0", false, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gh := connectivityGitHub{runner: connectivityCountRunner{
				outputs: map[string]string{repoEndpoint: tc.output, orgEndpoint: tc.output},
			}}
			for _, result := range []targetResult{
				testRepoTarget(t.Context(), gh, "example", "sample"),
				testOrgTarget(t.Context(), gh, "example"),
			} {
				if result.OK != tc.wantOK || result.Count != tc.count || result.Message == "" {
					t.Errorf("output=%q, repo=%q: OK=%v count=%d messagePresent=%v; want OK=%v count=%d",
						tc.output, result.Repo, result.OK, result.Count, result.Message != "", tc.wantOK, tc.count)
				}
			}
		})
	}
}

func TestConnectivityAggregateRejectsUnknownAndOverflowingCounts(t *testing.T) {
	const first = "/repos/example/first/dependabot/alerts?state=open"
	const second = "/repos/example/second/dependabot/alerts?state=open"
	maxInt := int(^uint(0) >> 1)
	for _, tc := range []struct {
		name   string
		first  string
		second string
		wantOK bool
		count  int
	}{
		{"zero", "0", "0\n", true, 0},
		{"valid total", " 3\n", "5", true, 8},
		{"maximum valid", strconv.Itoa(maxInt), "0", true, maxInt},
		{"empty member", "5", "", false, 0},
		{"malformed member", "7extra", "5", false, 0},
		{"negative member", "5", "-1", false, 0},
		{"overflow member", strconv.Itoa(maxInt) + "0", "0", false, 0},
		{"overflow total", strconv.Itoa(maxInt), "1", false, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			gh := connectivityGitHub{runner: connectivityCountRunner{
				repositoryList: "first\nsecond\n",
				outputs:        map[string]string{first: tc.first, second: tc.second},
			}}
			result := testUserRepoTarget(t.Context(), gh, "example")
			if result.OK != tc.wantOK || result.Count != tc.count || result.Message == "" {
				t.Errorf("outputs=(%q, %q): OK=%v count=%d messagePresent=%v; want OK=%v count=%d",
					tc.first, tc.second, result.OK, result.Count, result.Message != "", tc.wantOK, tc.count)
			}
		})
	}
}

func TestConnectivityOrgCountValidationDoesNotBroadenFallback(t *testing.T) {
	const orgEndpoint = "/orgs/example/dependabot/alerts?state=open"
	const repoEndpoint = "/repos/example/sample/dependabot/alerts?state=open"
	for _, tc := range []struct {
		name     string
		reported bool
		output   string
		wantOK   bool
		count    int
		calls    int32
	}{
		{"valid zero", true, "0", true, 0, 0},
		{"invalid count", true, "invalid", false, 0, 0},
		{"original command failure", false, "", true, 4, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			outputs := map[string]string{repoEndpoint: "4"}
			if tc.reported {
				outputs[orgEndpoint] = tc.output
			}
			gh := connectivityGitHub{runner: connectivityCountRunner{
				repositoryList: "sample\n",
				outputs:        outputs,
				repoListCalls:  &calls,
			}}
			results := testTargets(t.Context(), gh, []config.Target{{Owner: "example"}})
			if len(results) != 1 {
				t.Fatalf("expected one target, got %d", len(results))
			}
			if result := results[0]; result.OK != tc.wantOK || result.Count != tc.count || calls.Load() != tc.calls {
				t.Errorf("OK=%v count=%d fallbackCalls=%d; want OK=%v count=%d fallbackCalls=%d",
					result.OK, result.Count, calls.Load(), tc.wantOK, tc.count, tc.calls)
			}
		})
	}
}
