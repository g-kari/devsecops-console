package main

import (
	"flag"
	"os"
	"os/exec"
	"strings"
	"testing"
)

func TestCLICommandOrder(t *testing.T) {
	if os.Getenv("DSC_TEST_CLI_ORDER") == "child" {
		os.Args = append([]string{"dependabot-alert-notice"}, flag.Args()...)
		flag.CommandLine = flag.NewFlagSet(os.Args[0], flag.ExitOnError)
		main()
		return
	}
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		args []string
		code int
		want string
	}{
		{[]string{"--version", "findings", "--q", "private-marker"}, 2, "findings --help"},
		{[]string{"--config", "private-marker", "--web-url", "findings"}, 2, "findings --help"},
		{[]string{"--version", "--", "private-marker"}, 2, "サブコマンド"},
		{[]string{"--config", "findings", "--version"}, 0, "dependabot-alert-notice "},
		{[]string{"--help"}, 0, "findings --help"},
		{[]string{"findings", "--help"}, 0, "保存済みの指摘"},
	} {
		t.Run(strings.Join(tc.args, "_"), func(t *testing.T) {
			args := append([]string{"-test.run=^TestCLICommandOrder$", "--"}, tc.args...)
			cmd := exec.CommandContext(t.Context(), executable, args...)
			cmd.Dir = t.TempDir()
			cmd.Env = append(os.Environ(), "DSC_TEST_CLI_ORDER=child")
			out, err := cmd.CombinedOutput()
			if cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != tc.code ||
				!strings.Contains(string(out), tc.want) || strings.Contains(string(out), "private-marker") {
				t.Fatalf("unexpected exit or output: %v %s", err, out)
			}
		})
	}
}
