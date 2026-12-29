package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestUIGalleryUsesImmutableEventRevision(t *testing.T) {
	body, err := os.ReadFile(".github/workflows/ui-gallery.yml")
	if err != nil {
		t.Fatal(err)
	}
	var workflow struct {
		Jobs map[string]struct {
			Steps []struct {
				Name, Uses, Run string
				With            map[string]any
			}
		}
	}
	if err := yaml.Unmarshal(body, &workflow); err != nil {
		t.Fatal(err)
	}
	steps := workflow.Jobs["compare"].Steps
	if len(steps) < 2 || !strings.HasPrefix(steps[0].Uses, "actions/checkout@") || steps[0].With["ref"] != "${{ github.sha }}" || steps[0].With["fetch-depth"] != 0 || steps[0].With["persist-credentials"] != false {
		t.Fatal("gallery checkout must pin immutable event SHA, fetch parent history and not persist credentials")
	}
	if runtime.GOOS == "windows" {
		return
	}
	if _, err := exec.LookPath("git"); err != nil {
		t.Fatal(err)
	}
	script := steps[1].Run
	for _, tc := range []struct {
		name                      string
		actual, event, base, head int
		want                      bool
		release, diagnostic       string
	}{
		{"exact", 3, 3, 0, 1, true, "", ""},
		{"moving merge ref", 4, 3, 0, 1, false, "", "checkout HEAD expected=MERGE actual=MOVED"},
		{"same parents wrong merge SHA", 5, 3, 0, 1, false, "", "checkout HEAD expected=MERGE actual=DIFFERENT"},
		{"wrong event base", 3, 3, 2, 1, false, "", "base HEAD^1 expected=ADVANCED actual=BASE"},
		{"wrong event head", 3, 3, 0, 2, false, "", "head HEAD^2 expected=ADVANCED actual=HEAD_ID"},
		{"no merge commit", 1, 1, 0, 1, false, "", "head HEAD^2 expected=HEAD_ID actual=unavailable"},
		{"missing first parent", 0, 0, 0, 1, false, "", "base HEAD^1 expected=BASE actual=unavailable"},
		{"invalid base", 3, 3, 7, 1, false, "", "base HEAD^1 expected=invalid actual=BASE"},
		{"lightweight release", 1, 1, 0, 1, true, "v0.2.0", ""},
		{"annotated release", 1, 1, 0, 1, true, "v0.2.1", ""},
		{"older release manual repair", 6, 6, 0, 1, true, "dispatch", ""},
		{"wrong release event SHA", 6, 1, 0, 1, false, "v0.2.0", "checkout HEAD expected=HEAD_ID actual=LATER"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			after := filepath.Join(dir, "after")
			temp := filepath.Join(dir, "runner")
			for _, p := range []string{after, temp} {
				if err := os.Mkdir(p, 0700); err != nil {
					t.Fatal(err)
				}
			}
			// Ignore developer Git identity, hooks, working tree and index overrides.
			var env []string
			for _, item := range os.Environ() {
				if !strings.HasPrefix(item, "GIT_") {
					env = append(env, item)
				}
			}
			env = append(env, "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null", "GIT_AUTHOR_NAME=Fixture", "GIT_AUTHOR_EMAIL=fixture@example.invalid", "GIT_COMMITTER_NAME=Fixture", "GIT_COMMITTER_EMAIL=fixture@example.invalid")
			git := func(args ...string) string {
				t.Helper()
				cmd := exec.Command("git", args...)
				cmd.Dir = after
				cmd.Env = env
				out, err := cmd.CombinedOutput()
				if err != nil {
					t.Fatalf("git %v: %v: %s", args, err, out)
				}
				return strings.TrimSpace(string(out))
			}
			git("init", "-q")
			if err := os.Mkdir(filepath.Join(after, "scripts"), 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(after, "scripts", "prepare_ci_browser.sh"), []byte("fixture\n"), 0600); err != nil {
				t.Fatal(err)
			}
			git("add", "scripts")
			git("commit", "-qm", "base")
			base := git("rev-parse", "HEAD")
			tree := git("rev-parse", "HEAD^{tree}")
			head := git("commit-tree", tree, "-p", base, "-m", "head")
			movedBase := git("commit-tree", tree, "-p", base, "-m", "advanced base")
			merge := git("commit-tree", tree, "-p", base, "-p", head, "-m", "event merge")
			moved := git("commit-tree", tree, "-p", movedBase, "-p", head, "-m", "new merge")
			different := git("commit-tree", tree, "-p", base, "-p", head, "-m", "different merge")
			laterMain := git("commit-tree", tree, "-p", head, "-m", "later main")
			revs := []string{base, head, movedBase, merge, moved, different, laterMain, base + "\n::warning::fixture"}
			git("checkout", "-q", "--detach", revs[tc.actual])
			cmd := exec.Command("bash", "-c", script)
			cmd.Dir = after
			cmd.Env = append(append([]string(nil), env...), "RUNNER_TEMP="+temp, "GITHUB_SHA="+revs[tc.event], "BASE_SHA="+revs[tc.base], "HEAD_SHA="+revs[tc.head])
			if tc.release == "" {
				cmd.Env = append(cmd.Env, "GITHUB_EVENT_NAME=pull_request")
			} else {
				// Simulated read-only latest-release lookup, never the real CLI.
				git("tag", "v0.1.0", base)
				git("tag", "v0.2.0", head)
				git("tag", "-a", "v0.2.1", head, "-m", "annotated release")
				git("update-ref", "refs/remotes/origin/main", laterMain)
				if err := os.WriteFile(filepath.Join(temp, "gh"), []byte("#!/bin/sh\nprintf 'v0.1.0\\n'\n"), 0700); err != nil {
					t.Fatal(err)
				}
				cmd.Env = append(cmd.Env, "PATH="+temp+string(os.PathListSeparator)+os.Getenv("PATH"), "GITHUB_REPOSITORY=example/fixture", "CREATE_TAG=false")
				if tc.release == "dispatch" {
					cmd.Env = append(cmd.Env, "GITHUB_EVENT_NAME=workflow_dispatch", "GITHUB_REF=refs/heads/main", "RELEASE_TAG=v0.2.0")
				} else {
					cmd.Env = append(cmd.Env, "GITHUB_EVENT_NAME=push", "GITHUB_REF=refs/tags/"+tc.release, "RELEASE_TAG="+tc.release)
				}
			}
			out, err := cmd.CombinedOutput()
			if (err == nil) != tc.want {
				t.Fatalf("result=%v want pass=%v: %s", err, tc.want, out)
			}
			before := filepath.Join(dir, "before")
			if tc.want {
				if got := git("rev-parse", "HEAD"); got != head {
					t.Fatalf("after=%s want %s", got, head)
				}
				c := exec.Command("git", "-C", before, "rev-parse", "HEAD")
				c.Env = env
				b, e := c.CombinedOutput()
				if e != nil || strings.TrimSpace(string(b)) != base {
					t.Fatalf("before: %s %v", b, e)
				}
			} else {
				if cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != 1 {
					t.Fatalf("expected exit code 1, got %v", err)
				}
				want := strings.NewReplacer("MERGE", merge, "MOVED", moved, "DIFFERENT", different,
					"ADVANCED", movedBase, "BASE", base, "HEAD_ID", head, "LATER", laterMain).Replace(tc.diagnostic)
				if string(out) != "UI gallery mismatch: "+want+"\n" {
					t.Fatalf("unexpected diagnostic %q, want %q", out, want)
				}
				if got := git("rev-parse", "HEAD"); got != revs[tc.actual] {
					t.Fatal("incorrect event must not switch revisions")
				}
				if _, err := os.Stat(before); !os.IsNotExist(err) {
					t.Fatal("incorrect event must not create a before worktree")
				}
				if tc.actual != tc.event {
					if _, err := os.Stat(filepath.Join(temp, "prepare_ci_browser.sh")); !os.IsNotExist(err) {
						t.Fatal("wrong event SHA must fail before copying any checked-out script")
					}
				}
			}
		})
	}
}
