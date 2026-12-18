package web

import (
	"context"
	"strings"
	"sync"
	"testing"

	"github.com/g-kari/dependabot-alert-notice/internal/config"
	"github.com/g-kari/dependabot-alert-notice/internal/ghcommand"
)

type connectivityIdentityRunner struct {
	mu    sync.Mutex
	calls int
	fail  bool
}

func (r *connectivityIdentityRunner) Description() string { return "token_env (synthetic)" }
func (r *connectivityIdentityRunner) Identity(context.Context) (string, error) {
	if r.fail {
		return "", ghcommand.ErrIdentity
	}
	return "alice", nil
}
func (r *connectivityIdentityRunner) Output(_ context.Context, args ...string) ([]byte, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls++
	if r.fail {
		return nil, ghcommand.ErrIdentity
	}
	if args[0] == "repo" {
		return []byte("repo\n"), nil
	}
	return []byte("2"), nil
}

func TestConnectivityReusesSelectedAuthenticationForEveryProbe(t *testing.T) {
	runner := &connectivityIdentityRunner{}
	gh := connectivityGitHub{runner: runner}
	ctx := context.Background()
	status := testGH(ctx, gh)
	if !status.OK || !strings.Contains(status.Message, "token_env") {
		t.Fatalf("status=%+v", status)
	}
	if !testRepoTarget(ctx, gh, "org", "repo").OK || !testOrgTarget(ctx, gh, "org").OK || !testUserRepoTarget(ctx, gh, "org").OK {
		t.Fatal("probe failed")
	}
	if runner.calls != 4 {
		t.Fatalf("shared runner calls=%d", runner.calls)
	}
	runner.fail = true
	if testGH(ctx, gh).OK || testRepoTarget(ctx, gh, "org", "repo").OK || testUserRepoTarget(ctx, gh, "org").OK {
		t.Fatal("identity failure reported as success")
	}
}

func TestTUIAuthReferenceChangeRequiresRestart(t *testing.T) {
	a := config.Config{GitHubAuth: ghcommand.Settings{Mode: "inherited"}}
	b := a
	b.GitHubAuth = ghcommand.Settings{Mode: "token_env", TokenEnv: "FIXTURE_TOKEN"}
	if !restartForSettings(a, b) {
		t.Fatal("auth selection change not recognized")
	}
}

type connectivityAppFixture struct {
	connectivityIdentityRunner
	bound connectivityIdentityRunner
}

func (r *connectivityAppFixture) AppRepository(owner, repo string) (ghcommand.Runner, error) {
	if owner != "example" || repo != "portal" {
		return nil, ghcommand.ErrAppReadOnly
	}
	return &r.bound, nil
}

func TestConnectivityAppProbeBindsRepository(t *testing.T) {
	app := &connectivityAppFixture{}
	gh := connectivityGitHub{runner: app, app: true}
	if result := testGH(t.Context(), gh); !result.OK || !strings.Contains(result.Message, "GitHub App") {
		t.Fatal("missing App installation status")
	}
	if result := testRepoTarget(t.Context(), gh, "example", "portal"); !result.OK || result.Count != 2 {
		t.Fatal("missing repository-specific result")
	}
	if testUserRepoTarget(t.Context(), gh, "example").OK || app.calls != 0 || app.bound.calls != 1 {
		t.Fatal("App connectivity used unbound commands")
	}
}
