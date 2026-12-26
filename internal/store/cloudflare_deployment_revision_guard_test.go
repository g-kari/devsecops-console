package store

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/model"
)

func TestConfiguredCloudflareDeploymentObservationGuardsRevisionAndClock(t *testing.T) {
	s := New()
	t.Cleanup(func() { _ = s.Close() })
	ctx := t.Context()
	id := bindingTestIdentity(t, s, "revision-guard-asset")
	first, err := s.SaveCloudflareDeploymentBinding(ctx, bindingFixture(id), authorizedBinding)
	if err != nil {
		t.Fatal(err)
	}
	before := first.ConfiguredAt.Add(-time.Second)
	if err = s.RecordConfiguredCloudflareDeploymentObservation(ctx, first, deploymentAttempt(id, before, model.DeploymentFetchSuccess), deploymentSuccess(id, before, "before-config"), first.ConfiguredAt); !errors.Is(err, ErrDeploymentBindingConflict) {
		t.Fatalf("preconfiguration fetch accepted: %v", err)
	}
	validAt := first.ConfiguredAt
	if err = s.RecordConfiguredCloudflareDeploymentObservation(ctx, first, deploymentAttempt(id, validAt, model.DeploymentFetchSuccess), deploymentSuccess(id, validAt, "first-valid"), validAt); err != nil {
		t.Fatal(err)
	}
	disabled := first
	disabled.Enabled = false
	disabled, err = s.SaveCloudflareDeploymentBinding(ctx, disabled, authorizedBinding)
	if err != nil {
		t.Fatal(err)
	}
	afterDisable := disabled.ConfiguredAt.Add(time.Second)
	if _, err = s.QueryConfiguredCloudflareDeploymentObservation(ctx, first, afterDisable, time.Hour); !errors.Is(err, ErrDeploymentBindingConflict) {
		t.Fatalf("disabled config read accepted: %v", err)
	}
	if err = s.RecordConfiguredCloudflareDeploymentObservation(ctx, first, deploymentAttempt(id, afterDisable, model.DeploymentFetchEmpty), nil, afterDisable); !errors.Is(err, ErrDeploymentBindingConflict) {
		t.Fatalf("disabled config write accepted: %v", err)
	}
	enabled := disabled
	enabled.Enabled = true
	enabled, err = s.SaveCloudflareDeploymentBinding(ctx, enabled, authorizedBinding)
	if err != nil {
		t.Fatal(err)
	}
	at := enabled.ConfiguredAt.Add(time.Second)
	for _, test := range []struct {
		name     string
		expected CloudflareDeploymentBinding
	}{
		{"old revision", first},
		{"disabled revision", disabled},
		{"forged revision", func() CloudflareDeploymentBinding { x := enabled; x.Revision = first.Revision; return x }()},
		{"worker tag changed", func() CloudflareDeploymentBinding { x := enabled; x.WorkerTag = ""; return x }()},
		{"timestamp changed", func() CloudflareDeploymentBinding {
			x := enabled
			x.ConfiguredAt = x.ConfiguredAt.Add(-time.Second)
			return x
		}()},
		{"disabled caller", func() CloudflareDeploymentBinding { x := enabled; x.Enabled = false; return x }()},
	} {
		t.Run(test.name, func(t *testing.T) {
			if _, err := s.QueryConfiguredCloudflareDeploymentObservation(t.Context(), test.expected, at, time.Hour); !errors.Is(err, ErrDeploymentBindingConflict) {
				t.Fatalf("stale scope query: %v", err)
			}
			if err := s.RecordConfiguredCloudflareDeploymentObservation(t.Context(), test.expected, deploymentAttempt(id, at, model.DeploymentFetchSuccess), deploymentSuccess(id, at, "stale"), at); !errors.Is(err, ErrDeploymentBindingConflict) {
				t.Fatalf("stale scope write: %v", err)
			}
		})
	}
	p, err := s.QueryDeploymentObservation(ctx, id, at, time.Hour)
	if err != nil || p.LastSuccessful == nil || p.LastSuccessful.DeploymentID != "first-valid" {
		t.Fatalf("guard mutated historical record: %+v %v", p, err)
	}
	if err = s.RecordConfiguredCloudflareDeploymentObservation(ctx, enabled, deploymentAttempt(id, at, model.DeploymentFetchSuccess), deploymentSuccess(id, at, "new-valid"), at); err != nil {
		t.Fatal(err)
	}
	p, err = s.QueryConfiguredCloudflareDeploymentObservation(ctx, enabled, at, time.Hour)
	if err != nil || p.LastSuccessful == nil || p.LastSuccessful.DeploymentID != "new-valid" {
		t.Fatalf("fresh revision did not persist: %+v %v", p, err)
	}
}

func TestDeploymentObservationReadsHonorCancellationWhileWriteLocked(t *testing.T) {
	s := New()
	t.Cleanup(func() { _ = s.Close() })
	id := bindingTestIdentity(t, s, "cancel-read-asset")
	cfg, err := s.SaveCloudflareDeploymentBinding(t.Context(), bindingFixture(id), authorizedBinding)
	if err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	locked := true
	defer func() {
		if locked {
			s.mu.Unlock()
		}
	}()
	for _, read := range []func(context.Context) error{
		func(ctx context.Context) error {
			_, err := s.QueryDeploymentObservation(ctx, id, time.Now(), time.Hour)
			return err
		},
		func(ctx context.Context) error {
			_, err := s.QueryConfiguredCloudflareDeploymentObservation(ctx, cfg, time.Now(), time.Hour)
			return err
		},
	} {
		ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
		done := make(chan error, 1)
		go func() { done <- read(ctx) }()
		select {
		case err := <-done:
			cancel()
			if !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("read did not cancel under lock: %v", err)
			}
		case <-time.After(time.Second):
			cancel()
			// Unlock before failing so the goroutine cannot leak if a regression
			// reintroduces an unconditional RLock.
			s.mu.Unlock()
			locked = false
			err := <-done
			t.Fatalf("read lock ignored cancellation; returned %v after unlock", err)
		}
	}
}
