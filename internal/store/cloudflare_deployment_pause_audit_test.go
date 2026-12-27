package store

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/model"
)

func newPauseBindingFixture(t *testing.T) (*Store, CloudflareDeploymentBinding) {
	t.Helper()
	s, err := NewWithPath(filepath.Join(t.TempDir(), "pause.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	id := bindingTestIdentity(t, s, "pause-asset")
	b, err := s.SaveCloudflareDeploymentBinding(t.Context(), bindingFixture(id), authorizedBinding)
	if err != nil {
		t.Fatal(err)
	}
	return s, b
}

func TestPauseBindingAuditRechecksAtCommitAndRollsBackOnDuplicate(t *testing.T) {
	s, b := newPauseBindingFixture(t)
	candidate := b
	candidate.Enabled = false
	calls := 0
	revoked := errors.New("synthetic access revoked")
	at := time.Now().UTC()
	audit := DeploymentBindingPauseAudit{DecisionID: strings.Repeat("1", 64), ActorDigest: strings.Repeat("2", 64), Recheck: func(_ context.Context, id model.DeploymentIdentity) (time.Time, error) {
		if id != b.Identity {
			t.Fatal("recheck wrong scope")
		}
		calls++
		if calls == 2 {
			return time.Time{}, revoked
		}
		return at, nil
	}}
	if _, err := s.PauseAuditedCloudflareDeploymentBinding(t.Context(), candidate, audit); !errors.Is(err, revoked) {
		t.Fatalf("revoked commit: %v", err)
	}
	got, err := s.GetCloudflareDeploymentBinding(t.Context(), b.Identity.AssetID, b.Identity.Environment)
	if err != nil || got == nil || *got != b {
		t.Fatalf("rollback lost enabled binding: %+v %v", got, err)
	}
	events, err := s.QueryEvents(t.Context(), b.Identity.AssetID)
	if err != nil || len(events) != 0 {
		t.Fatalf("revoked operation left events: %+v %v", events, err)
	}
	audit.Recheck = func(_ context.Context, id model.DeploymentIdentity) (time.Time, error) {
		if id != b.Identity {
			t.Fatal("wrong scope")
		}
		return at, nil
	}
	paused, err := s.PauseAuditedCloudflareDeploymentBinding(t.Context(), candidate, audit)
	if err != nil || paused.Enabled {
		t.Fatalf("confirmed pause: %+v %v", paused, err)
	}
	// Privileged fixture creates a new revision independently of the GUI.
	paused.Enabled = true
	enabled, err := s.SaveCloudflareDeploymentBinding(t.Context(), paused, authorizedBinding)
	if err != nil {
		t.Fatal(err)
	}
	candidate = enabled
	candidate.Enabled = false
	if _, err = s.PauseAuditedCloudflareDeploymentBinding(t.Context(), candidate, audit); err == nil {
		t.Fatal("duplicate receipt committed")
	}
	got, err = s.GetCloudflareDeploymentBinding(t.Context(), enabled.Identity.AssetID, enabled.Identity.Environment)
	if err != nil || got == nil || *got != enabled {
		t.Fatalf("receipt failure lost current revision: %+v %v", got, err)
	}
}

func TestPauseBindingAuditWaitForWriteLockHonorsCancellation(t *testing.T) {
	s, b := newPauseBindingFixture(t)
	b.Enabled = false
	audit := DeploymentBindingPauseAudit{DecisionID: strings.Repeat("3", 64), ActorDigest: strings.Repeat("4", 64), Recheck: func(_ context.Context, _ model.DeploymentIdentity) (time.Time, error) { return time.Now().UTC(), nil }}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	s.mu.RLock()
	result := make(chan error, 1)
	go func() { _, err := s.PauseAuditedCloudflareDeploymentBinding(ctx, b, audit); result <- err }()
	select {
	case err := <-result:
		s.mu.RUnlock()
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("got %v, want timeout", err)
		}
	case <-time.After(200 * time.Millisecond):
		s.mu.RUnlock()
		err := <-result
		t.Fatalf("cancelled pause blocked waiting for store lock: %v", err)
	}
	got, err := s.GetCloudflareDeploymentBinding(t.Context(), b.Identity.AssetID, b.Identity.Environment)
	if err != nil || got == nil || !got.Enabled || got.Revision != b.Revision {
		t.Fatalf("cancelled pause changed binding: %+v %v", got, err)
	}
}

func TestPauseBindingAuditRetainsExactEnvironmentReference(t *testing.T) {
	s, b := newPauseBindingFixture(t)
	stage := bindingFixture(b.Identity)
	stage.Identity.Environment = "staging"
	stage, err := s.SaveCloudflareDeploymentBinding(t.Context(), stage, authorizedBinding)
	if err != nil {
		t.Fatal(err)
	}
	pause := func(x CloudflareDeploymentBinding, decision string) CloudflareDeploymentBinding {
		t.Helper()
		x.Enabled = false
		result, err := s.PauseAuditedCloudflareDeploymentBinding(t.Context(), x, DeploymentBindingPauseAudit{
			DecisionID: strings.Repeat(decision, 64), ActorDigest: strings.Repeat("2", 64), Recheck: func(context.Context, model.DeploymentIdentity) (time.Time, error) { return time.Now().UTC(), nil },
		})
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	paused := pause(b, "5")
	pausedStage := pause(stage, "6")
	// Independently configured new target keeps the old pause receipt intact.
	paused.Enabled = true
	paused.Identity.Target = "new-fixture-target"
	after, err := s.SaveCloudflareDeploymentBinding(t.Context(), paused, authorizedBinding)
	if err != nil {
		t.Fatal(err)
	}
	again := pause(after, "7")
	events, err := s.QueryEvents(t.Context(), b.Identity.AssetID)
	if err != nil || len(events) != 3 {
		t.Fatalf("expected 3 receipts: %+v %v", events, err)
	}
	ref := func(x CloudflareDeploymentBinding) string {
		return fmt.Sprintf("deployment-binding:%x:%d", sha256.Sum256([]byte(x.Identity.AssetID+"\x00"+x.Identity.Environment)), x.Revision)
	}
	for i, pair := range [][2]CloudflareDeploymentBinding{{b, paused}, {stage, pausedStage}, {after, again}} {
		if events[i].BeforeRef != ref(pair[0]) || events[i].AfterRef != ref(pair[1]) {
			t.Fatalf("receipt %d lacks exact persisted environment reference: %+v", i, events[i])
		}
	}
}

func TestPauseBindingAuditInitialRecheckPreservesCause(t *testing.T) {
	s, b := newPauseBindingFixture(t)
	b.Enabled = false
	unavailable := errors.New("synthetic authorization audit unavailable")
	_, err := s.PauseAuditedCloudflareDeploymentBinding(t.Context(), b, DeploymentBindingPauseAudit{
		DecisionID: strings.Repeat("8", 64), ActorDigest: strings.Repeat("9", 64),
		Recheck: func(context.Context, model.DeploymentIdentity) (time.Time, error) { return time.Time{}, unavailable },
	})
	if !errors.Is(err, unavailable) || !errors.Is(err, ErrDeploymentBindingUnauthorized) {
		t.Fatalf("initial failure cause lost: %v", err)
	}
}
