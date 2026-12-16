package main

import (
	"bytes"
	"errors"
	"io"
	"path/filepath"
	"strings"
	"testing"
)

type fakeStartup struct {
	current      startupState
	accept       bool
	invalid      bool
	changeFailed bool
	confirmCount int
	changeCount  int
	launchCount  int
}

func (app *fakeStartup) state() (startupState, error) {
	return app.current, nil
}

func (app *fakeStartup) checkInstall() error {
	if app.invalid {
		return errors.New("missing installation")
	}
	return nil
}

func (app *fakeStartup) confirm(_ bool) (bool, error) {
	app.confirmCount++
	return app.accept, nil
}

func (app *fakeStartup) change(enable bool) error {
	app.changeCount++
	if app.changeFailed {
		return nil
	}
	app.current = startupAbsent
	if enable {
		app.current = startupRegistered
	}
	return nil
}

func (app *fakeStartup) prepareLaunch() error {
	app.launchCount++
	return nil
}

func TestStartupRequiresExplicitConfirmation(t *testing.T) {
	app := &fakeStartup{}
	var out bytes.Buffer
	run := func(action string, want startupState, confirmations, changes int) string {
		t.Helper()
		out.Reset()
		launch, err := processStartup(action, app, &out)
		if err != nil || launch || app.current != want || app.confirmCount != confirmations || app.changeCount != changes || app.launchCount != 0 {
			t.Fatalf("%s: state=%+v launch=%t err=%v", action, app, launch, err)
		}
		return out.String()
	}
	if msg := run("status", startupAbsent, 0, 0); !strings.Contains(msg, "未登録") {
		t.Fatalf("initial state: %q", msg)
	}
	run("enable", startupAbsent, 1, 0)
	app.accept = true
	run("enable", startupRegistered, 2, 1)
	run("enable", startupRegistered, 2, 1)
	if msg := run("status", startupRegistered, 2, 1); !strings.Contains(msg, "登録あり") || !strings.Contains(msg, "startup settings") {
		t.Fatalf("registered state: %q", msg)
	}
	app.accept = false
	run("disable", startupRegistered, 3, 1)
	app.accept = true
	app.invalid = true
	run("disable", startupAbsent, 4, 2)
	run("disable", startupAbsent, 4, 2)
}

func TestStartupRejectsConflictsAndVerifiesChanges(t *testing.T) {
	for _, action := range []string{"enable", "disable", "launch", "status"} {
		app := &fakeStartup{current: startupConflict, accept: true}
		launch, err := processStartup(action, app, io.Discard)
		if launch || err == nil || app.confirmCount != 0 || app.changeCount != 0 || app.launchCount != 0 {
			t.Errorf("conflict: %s state=%+v launch=%t err=%v", action, app, launch, err)
		}
	}
	app := &fakeStartup{invalid: true, accept: true}
	if _, err := processStartup("enable", app, io.Discard); err == nil || app.confirmCount != 0 || app.changeCount != 0 {
		t.Fatal("invalid installation allowed")
	}
	app.invalid, app.changeFailed = false, true
	if _, err := processStartup("enable", app, io.Discard); err == nil || app.changeCount != 1 {
		t.Fatal("reported successful registration without verification")
	}
}

func TestStartupLaunchRequiresValidRegistration(t *testing.T) {
	app := &fakeStartup{}
	if launch, err := processStartup("launch", app, io.Discard); err == nil || launch || app.launchCount != 0 {
		t.Fatal("started without registration")
	}
	app.current = startupRegistered
	app.invalid = true
	if launch, err := processStartup("launch", app, io.Discard); err == nil || launch || app.launchCount != 0 {
		t.Fatal("started without a valid local installation")
	}
	app.invalid = false
	launch, err := processStartup("launch", app, io.Discard)
	if err != nil || !launch || app.launchCount != 1 || app.changeCount != 0 || app.confirmCount != 0 {
		t.Fatalf("launch: state=%+v launch=%t err=%v", app, launch, err)
	}
}

func TestStartupRegistrationMustMatchWholeValue(t *testing.T) {
	if !matchesStartupRegistration("a本", []byte{97, 0, 0x2c, 0x67, 0, 0}) {
		t.Fatal("valid Windows string was rejected")
	}
	for _, data := range [][]byte{nil, {97, 0}, {97, 0, 0, 0, 1, 0}, {98, 0, 0, 0}} {
		if matchesStartupRegistration("a", data) {
			t.Fatalf("unrelated registration accepted: %x", data)
		}
	}
}

func TestStartupCommandOnlyRunsInstalledRelease(t *testing.T) {
	base := filepath.Join(t.TempDir(), "日本語 with spaces")
	exe := filepath.Join(base, startupExecutable)
	command, err := startupCommand(exe, "0.6.3")
	if err != nil || command != `"`+exe+`" startup launch` {
		t.Fatalf("command=%q err=%v", command, err)
	}
	for _, file := range []string{
		startupExecutable,
		filepath.Join(base, "another.exe"),
		filepath.Join(base, strings.Repeat("🚀", 125), startupExecutable),
		filepath.Join(base, "invalid\"path", startupExecutable),
	} {
		if _, err := startupCommand(file, "0.6.3"); err == nil {
			t.Errorf("accepted invalid path %q", file)
		}
	}
	for _, build := range []string{"", "dev", "0.0.0-trial.g1234", "1.0.0-rc1"} {
		if _, err := startupCommand(exe, build); err == nil {
			t.Errorf("accepted non-release build %q", build)
		}
	}
	for _, args := range [][]string{{"unknown"}, {"enable", "--config", "other.yaml"}, {"launch", "another.exe"}} {
		if _, err := runStartupCLI(args, io.Discard); err == nil {
			t.Errorf("accepted unexpected arguments %v", args)
		}
	}
}
