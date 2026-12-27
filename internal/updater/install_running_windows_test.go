//go:build windows

package updater

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestInstallBinaryWithRunningImage exercises the Windows image lock with an
// actual running subprocess, not just a writable .exe-shaped text fixture. It
// does not test release lookup, app restart, or persistence.
func TestInstallBinaryWithRunningImage(t *testing.T) {
	dir := t.TempDir()
	testImage, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	imageBytes, err := os.ReadFile(testImage)
	if err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(dir, "dependabot-alert-notice.exe")
	candidate := filepath.Join(dir, "candidate.exe")
	for _, path := range []string{target, candidate} {
		if err := os.WriteFile(path, imageBytes, 0700); err != nil {
			t.Fatal(err)
		}
	}
	oldInfo, err := runningImageFileInfo(target)
	if err != nil {
		t.Fatal(err)
	}
	nextInfo, err := runningImageFileInfo(candidate)
	if err != nil {
		t.Fatal(err)
	}
	if os.SameFile(oldInfo, nextInfo) {
		t.Fatal("fixture files must be independent copies")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	holder := exec.CommandContext(ctx, target, "-test.run=^TestInstallBinaryRunningImageChild$")
	holder.Env = append(os.Environ(), "DEVSECOPS_RUNNING_IMAGE_TEST=hold")
	stdin, err := holder.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := holder.StdoutPipe()
	if err != nil {
		_ = stdin.Close()
		t.Fatal(err)
	}
	if err := holder.Start(); err != nil {
		_ = stdin.Close()
		_ = stdout.Close()
		t.Fatal(err)
	}
	waited := false
	defer func() {
		_ = stdin.Close()
		if !waited {
			_ = holder.Process.Kill()
			_ = holder.Wait()
		}
	}()
	// Context kills the child and closes stdout if readiness is never reached.
	reader := bufio.NewReader(stdout)
	line, err := reader.ReadString('\n')
	if err != nil || strings.TrimSpace(line) != "running-image-ready" {
		t.Fatalf("child readiness line=%q err=%v", line, err)
	}

	if err := installBinary(candidate, target); err != nil {
		t.Fatalf("replace actively running image: %v", err)
	}
	installed, err := runningImageFileInfo(target)
	if err != nil || !os.SameFile(installed, nextInfo) {
		t.Fatalf("target does not identify the staged file after replacement: %v", err)
	}
	backup := target + ".old"
	old, err := runningImageFileInfo(backup)
	if !os.IsNotExist(err) && (err != nil || !os.SameFile(old, oldInfo)) {
		t.Fatalf("running file was not preserved under .old: %v", err)
	}

	next := exec.CommandContext(ctx, target, "-test.run=^TestInstallBinaryRunningImageChild$")
	next.Env = append(os.Environ(), "DEVSECOPS_RUNNING_IMAGE_TEST=check")
	out, err := next.CombinedOutput()
	if err != nil || !bytes.Contains(out, []byte("replacement-image-started")) {
		t.Fatalf("replacement did not start while original was running: %v: %s", err, out)
	}

	if _, err := io.WriteString(stdin, "still-alive?\n"); err != nil {
		t.Fatal(err)
	}
	line, err = reader.ReadString('\n')
	if err != nil || strings.TrimSpace(line) != "still-alive" {
		t.Fatalf("original not alive after replacement start: line=%q err=%v", line, err)
	}
	if err := stdin.Close(); err != nil {
		t.Fatal(err)
	}
	_, readErr := io.Copy(io.Discard, reader)
	waitErr := holder.Wait()
	waited = true
	if readErr != nil || waitErr != nil {
		t.Fatalf("original did not exit cleanly: read=%v wait=%v", readErr, waitErr)
	}
	if err := os.Remove(backup); err != nil && !os.IsNotExist(err) {
		t.Fatalf("retired copy could not be removed after exit: %v", err)
	}
}

// File.Stat reads the file identity through an open handle before renaming.
func runningImageFileInfo(path string) (os.FileInfo, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	info, statErr := f.Stat()
	if closeErr := f.Close(); closeErr != nil {
		return nil, errors.Join(statErr, fmt.Errorf("close running image: %w", closeErr))
	}
	return info, statErr
}

func TestInstallBinaryRunningImageChild(t *testing.T) {
	switch os.Getenv("DEVSECOPS_RUNNING_IMAGE_TEST") {
	case "hold":
		fmt.Println("running-image-ready")
		reader := bufio.NewReader(os.Stdin)
		line, err := reader.ReadString('\n')
		if err != nil || line != "still-alive?\n" {
			t.Fatalf("holder ping line=%q err=%v", line, err)
		}
		fmt.Println("still-alive")
		if _, err := io.Copy(io.Discard, reader); err != nil {
			t.Fatal(err)
		}
	case "check":
		fmt.Println("replacement-image-started")
	default:
		t.Skip("subprocess helper")
	}
}
