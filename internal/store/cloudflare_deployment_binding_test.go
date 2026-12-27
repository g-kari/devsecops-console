package store

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/model"
)

func bindingTestIdentity(t *testing.T, s *Store, asset string) model.DeploymentIdentity {
	t.Helper()
	id := deploymentStoreFixture(t, s, asset)
	id.Account = strings.Repeat("b", 32)
	return id
}

func bindingFixture(id model.DeploymentIdentity) CloudflareDeploymentBinding {
	return CloudflareDeploymentBinding{Identity: id, WorkerTag: strings.Repeat("a", 32), Enabled: true}
}

func authorizedBinding(ctx context.Context, id model.DeploymentIdentity) error {
	return ctx.Err()
}

func TestCloudflareDeploymentBindingPersistenceAndObservationSeparation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "bindings.sqlite")
	s, err := NewWithPath(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	ctx := t.Context()
	id := bindingTestIdentity(t, s, "asset")
	now := time.Date(2026, 12, 25, 9, 0, 0, 0, time.UTC)
	if err := s.RecordDeploymentObservation(ctx, id, deploymentAttempt(id, now, model.DeploymentFetchSuccess), deploymentSuccess(id, now, "historical-deployment"), now); err != nil {
		t.Fatal(err)
	}
	// An observed target cannot silently become configured.
	got, err := s.GetCloudflareDeploymentBinding(ctx, id.AssetID, id.Environment)
	if got != nil || err != nil {
		t.Fatalf("observation treated as config: %+v, %v", got, err)
	}
	page, err := s.ListCloudflareDeploymentBindings(ctx, id.AssetID, 10)
	if err != nil || len(page.Bindings) != 0 || !page.Complete {
		t.Fatalf("initial list %+v, %v", page, err)
	}
	candidate := bindingFixture(id)
	candidate.WorkerTag = "" // an optional lookup tag is not required
	saved, err := s.SaveCloudflareDeploymentBinding(ctx, candidate, authorizedBinding)
	if err != nil || saved.Revision <= 0 || saved.Identity != id || !saved.Enabled || saved.WorkerTag != candidate.WorkerTag {
		t.Fatalf("save %+v, %v", saved, err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = NewWithPath(path)
	if err != nil {
		t.Fatal(err)
	}
	got, err = s.GetCloudflareDeploymentBinding(ctx, id.AssetID, id.Environment)
	if err != nil || got == nil || *got != saved {
		t.Fatalf("restart %+v, %v; want %+v", got, err, saved)
	}
	disabled := saved
	disabled.Enabled = false
	mismatch := disabled
	mismatch.Identity.Target = "not-the-current-worker"
	if _, err := s.SaveCloudflareDeploymentBinding(ctx, mismatch, authorizedBinding); !errors.Is(err, ErrInvalidDeploymentBinding) {
		t.Fatalf("disable changed the target: %v", err)
	}
	stopped, err := s.SaveCloudflareDeploymentBinding(ctx, disabled, authorizedBinding)
	if err != nil || stopped.Enabled || stopped.Revision <= saved.Revision {
		t.Fatalf("disable %+v, %v", stopped, err)
	}
	// Disabled is a revisioned tombstone and historical data remains intact.
	got, err = s.GetCloudflareDeploymentBinding(ctx, id.AssetID, id.Environment)
	if err != nil || got == nil || *got != stopped {
		t.Fatalf("disabled tombstone %+v, %v", got, err)
	}
	observation, err := s.QueryDeploymentObservation(ctx, id, now, time.Hour)
	if err != nil || observation.LastSuccessful == nil || observation.LastSuccessful.DeploymentID != "historical-deployment" {
		t.Fatalf("history not retained: %+v, %v", observation, err)
	}
	rebind := stopped
	rebind.Enabled = true
	rebind.Identity.Target = "worker-new"
	rebound, err := s.SaveCloudflareDeploymentBinding(ctx, rebind, authorizedBinding)
	if err != nil || rebound.Revision <= stopped.Revision || rebound.Identity != rebind.Identity {
		t.Fatalf("rebind %+v %v", rebound, err)
	}
	observation, err = s.QueryDeploymentObservation(ctx, rebound.Identity, now, time.Hour)
	if err != nil || observation.State != model.DeploymentStateMissing {
		t.Fatalf("new binding borrowed old history: %+v %v", observation, err)
	}
}

func TestCloudflareDeploymentBindingCASAndScope(t *testing.T) {
	s := New()
	t.Cleanup(func() { _ = s.Close() })
	ctx := t.Context()
	first := bindingTestIdentity(t, s, "first")
	second := bindingTestIdentity(t, s, "second")
	a, err := s.SaveCloudflareDeploymentBinding(ctx, bindingFixture(first), authorizedBinding)
	if err != nil {
		t.Fatal(err)
	}
	b, err := s.SaveCloudflareDeploymentBinding(ctx, bindingFixture(second), authorizedBinding)
	if err != nil {
		t.Fatal(err)
	}
	if b.Revision == a.Revision {
		t.Fatal("revision shared across different asset")
	}
	stage := first
	stage.Environment = "staging"
	c, err := s.SaveCloudflareDeploymentBinding(ctx, bindingFixture(stage), authorizedBinding)
	if err != nil || c.Revision == a.Revision {
		t.Fatalf("revision %+v, %v", c, err)
	}
	// Neither same-key initial write nor a revision borrowed from another scope may overwrite.
	for _, test := range []CloudflareDeploymentBinding{bindingFixture(first),
		{Identity: second, WorkerTag: a.WorkerTag, Enabled: false, Revision: a.Revision},
		{Identity: stage, WorkerTag: a.WorkerTag, Enabled: false, Revision: a.Revision}} {
		if _, err := s.SaveCloudflareDeploymentBinding(ctx, test, authorizedBinding); !errors.Is(err, ErrDeploymentBindingConflict) {
			t.Fatalf("wrong scope/revision accepted: %+v, %v", test, err)
		}
	}
	next := a
	next.Identity.Target = "replacement"
	fresh, err := s.SaveCloudflareDeploymentBinding(ctx, next, authorizedBinding)
	if err != nil || fresh.Revision <= a.Revision {
		t.Fatalf("updated %+v, %v", fresh, err)
	}
	if _, err := s.SaveCloudflareDeploymentBinding(ctx, a, authorizedBinding); !errors.Is(err, ErrDeploymentBindingConflict) {
		t.Fatalf("stale write accepted: %v", err)
	}
	bCurrent, err := s.GetCloudflareDeploymentBinding(ctx, second.AssetID, second.Environment)
	if err != nil || bCurrent == nil || *bCurrent != b {
		t.Fatalf("other asset changed: %+v, %v", bCurrent, err)
	}
	cCurrent, err := s.GetCloudflareDeploymentBinding(ctx, stage.AssetID, stage.Environment)
	if err != nil || cCurrent == nil || *cCurrent != c {
		t.Fatalf("other environment changed: %+v, %v", cCurrent, err)
	}
}

func TestCloudflareDeploymentBindingRequiresAuthorityAndRejectsInvalidInput(t *testing.T) {
	s := New()
	t.Cleanup(func() { _ = s.Close() })
	ctx := t.Context()
	id := bindingTestIdentity(t, s, "asset")
	candidate := bindingFixture(id)
	if _, err := s.SaveCloudflareDeploymentBinding(ctx, candidate, nil); !errors.Is(err, ErrDeploymentBindingUnauthorized) {
		t.Fatalf("nil authority: %v", err)
	}
	var seen model.DeploymentIdentity
	denied := func(_ context.Context, scope model.DeploymentIdentity) error {
		seen = scope
		return errors.New("denied")
	}
	if _, err := s.SaveCloudflareDeploymentBinding(ctx, candidate, denied); !errors.Is(err, ErrDeploymentBindingUnauthorized) || seen != id {
		t.Fatalf("denied scope %+v, %v", seen, err)
	}
	for _, tc := range []struct {
		name   string
		mutate func(*CloudflareDeploymentBinding)
	}{
		{"url", func(b *CloudflareDeploymentBinding) { b.Identity.Target = "https://example.invalid" }},
		{"account", func(b *CloudflareDeploymentBinding) { b.Identity.Account = "fixture-account" }},
		{"target-path", func(b *CloudflareDeploymentBinding) { b.Identity.Target = "worker/target" }},
		{"provider", func(b *CloudflareDeploymentBinding) { b.Identity.Provider = "aws" }},
		{"repository", func(b *CloudflareDeploymentBinding) { b.Identity.Repository = "wrong" }},
		{"tag", func(b *CloudflareDeploymentBinding) { b.WorkerTag = "bad" }},
		{"environment", func(b *CloudflareDeploymentBinding) { b.Identity.Environment = " production " }},
		{"negative-revision", func(b *CloudflareDeploymentBinding) { b.Revision = -1 }},
		{"initially-disabled", func(b *CloudflareDeploymentBinding) { b.Enabled = false }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := candidate
			tc.mutate(&b)
			if _, err := s.SaveCloudflareDeploymentBinding(ctx, b, authorizedBinding); !errors.Is(err, ErrInvalidDeploymentBinding) {
				t.Fatalf("invalid binding accepted: %v", err)
			}
		})
	}
	missing := candidate
	missing.Identity.AssetID = "missing"
	if _, err := s.SaveCloudflareDeploymentBinding(ctx, missing, authorizedBinding); !errors.Is(err, ErrDeploymentAssetMissing) {
		t.Fatalf("missing asset write: %v", err)
	}
	got, err := s.GetCloudflareDeploymentBinding(ctx, id.AssetID, id.Environment)
	if err != nil || got != nil {
		t.Fatalf("unauthorized or invalid input changed state: %+v %v", got, err)
	}
}

func TestCloudflareDeploymentBindingBoundedList(t *testing.T) {
	s := New()
	t.Cleanup(func() { _ = s.Close() })
	ctx := t.Context()
	id := bindingTestIdentity(t, s, "asset")
	for _, env := range []string{"z", "a", "m"} {
		d := id
		d.Environment = env
		if _, err := s.SaveCloudflareDeploymentBinding(ctx, bindingFixture(d), authorizedBinding); err != nil {
			t.Fatal(err)
		}
	}
	other := bindingTestIdentity(t, s, "other")
	if _, err := s.SaveCloudflareDeploymentBinding(ctx, bindingFixture(other), authorizedBinding); err != nil {
		t.Fatal(err)
	}
	p, err := s.ListCloudflareDeploymentBindings(ctx, id.AssetID, 2)
	if err != nil || p.Complete || len(p.Bindings) != 2 || p.Bindings[0].Identity.Environment != "a" || p.Bindings[1].Identity.Environment != "m" {
		t.Fatalf("partial page %+v %v", p, err)
	}
	p, err = s.ListCloudflareDeploymentBindings(ctx, id.AssetID, 3)
	if err != nil || !p.Complete || len(p.Bindings) != 3 || p.Bindings[2].Identity.Environment != "z" {
		t.Fatalf("complete page %+v %v", p, err)
	}
	for _, limit := range []int{0, -1, 101} {
		if _, err := s.ListCloudflareDeploymentBindings(ctx, id.AssetID, limit); !errors.Is(err, ErrInvalidDeploymentBinding) {
			t.Fatalf("unbounded limit %d: %v", limit, err)
		}
	}
}

func TestCloudflareDeploymentBindingConcurrentRevisionWinsOnce(t *testing.T) {
	s := New()
	t.Cleanup(func() { _ = s.Close() })
	ctx := t.Context()
	id := bindingTestIdentity(t, s, "asset")
	initial, err := s.SaveCloudflareDeploymentBinding(ctx, bindingFixture(id), authorizedBinding)
	if err != nil {
		t.Fatal(err)
	}
	results := make(chan error, 2)
	var group sync.WaitGroup
	for _, target := range []string{"new-a", "new-b"} {
		group.Go(func() {
			candidate := initial
			candidate.Identity.Target = target
			_, err := s.SaveCloudflareDeploymentBinding(ctx, candidate, authorizedBinding)
			results <- err
		})
	}
	group.Wait()
	close(results)
	success, conflict := 0, 0
	for err := range results {
		switch {
		case err == nil:
			success++
		case errors.Is(err, ErrDeploymentBindingConflict):
			conflict++
		default:
			t.Fatalf("unexpected write result %v", err)
		}
	}
	if success != 1 || conflict != 1 {
		t.Fatalf("success %d conflict %d", success, conflict)
	}
}

func TestCloudflareDeploymentBindingRetargetRequiresAuthorityForOldAndNewScope(t *testing.T) {
	s := New()
	t.Cleanup(func() { _ = s.Close() })
	ctx := t.Context()
	id := bindingTestIdentity(t, s, "asset")
	old, err := s.SaveCloudflareDeploymentBinding(ctx, bindingFixture(id), authorizedBinding)
	if err != nil {
		t.Fatal(err)
	}
	next := old
	next.Identity.Target = "new-target"
	for _, denied := range []model.DeploymentIdentity{old.Identity, next.Identity} {
		authorize := func(_ context.Context, scope model.DeploymentIdentity) error {
			if scope == denied {
				return errors.New("scope denied")
			}
			return nil
		}
		if _, err := s.SaveCloudflareDeploymentBinding(ctx, next, authorize); !errors.Is(err, ErrDeploymentBindingUnauthorized) {
			t.Fatalf("write accepted without authority for %+v: %v", denied, err)
		}
		got, err := s.GetCloudflareDeploymentBinding(ctx, id.AssetID, id.Environment)
		if err != nil || got == nil || *got != old {
			t.Fatalf("denied retarget modified binding: %+v %v", got, err)
		}
	}
	var checked []model.DeploymentIdentity
	got, err := s.SaveCloudflareDeploymentBinding(ctx, next, func(_ context.Context, scope model.DeploymentIdentity) error {
		checked = append(checked, scope)
		return nil
	})
	if err != nil || got.Identity != next.Identity || len(checked) != 2 {
		t.Fatalf("authorized retarget not checked twice: %+v %v (%+v)", got, err, checked)
	}
}

func TestCloudflareDeploymentBindingStoredInvalidRowsFailClosed(t *testing.T) {
	s := New()
	t.Cleanup(func() { _ = s.Close() })
	ctx := t.Context()
	id := bindingTestIdentity(t, s, "asset")
	b, err := s.SaveCloudflareDeploymentBinding(ctx, bindingFixture(id), authorizedBinding)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.ExecContext(ctx, "UPDATE asset_cloudflare_deployment_bindings SET target='bad/path' WHERE revision=?", b.Revision); err != nil {
		t.Fatal(err)
	}
	got, err := s.GetCloudflareDeploymentBinding(ctx, id.AssetID, id.Environment)
	if err == nil || got != nil {
		t.Fatalf("invalid stored target returned: %+v %v", got, err)
	}
	page, err := s.ListCloudflareDeploymentBindings(ctx, id.AssetID, 100)
	if err == nil || len(page.Bindings) != 0 || page.Complete {
		t.Fatalf("invalid binding list returned: %+v %v", page, err)
	}
	if _, err := s.SaveCloudflareDeploymentBinding(ctx, b, authorizedBinding); err == nil {
		t.Fatal("corrupt stored configuration silently overwritten")
	}
}

func TestCloudflareDeploymentBindingConfiguredAtIsServerGeneratedPerRevision(t *testing.T) {
	path := filepath.Join(t.TempDir(), "bindings.sqlite")
	s, err := NewWithPath(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	ctx := t.Context()
	id := bindingTestIdentity(t, s, "asset")
	candidate := bindingFixture(id)
	candidate.ConfiguredAt = time.Date(2099, 1, 1, 0, 0, 0, 0, time.UTC)
	before := time.Now().UTC()
	saved, err := s.SaveCloudflareDeploymentBinding(ctx, candidate, authorizedBinding)
	after := time.Now().UTC()
	if err != nil || saved.ConfiguredAt.Before(before) || saved.ConfiguredAt.After(after) || saved.ConfiguredAt.Location() != time.UTC {
		t.Fatalf("server time %+v, %v, window %s/%s", saved, err, before, after)
	}
	disable := saved
	disable.Enabled = false
	disabled, err := s.SaveCloudflareDeploymentBinding(ctx, disable, authorizedBinding)
	if err != nil || !disabled.ConfiguredAt.After(saved.ConfiguredAt) {
		t.Fatalf("disable timestamp %+v %v", disabled, err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = NewWithPath(path)
	if err != nil {
		t.Fatal(err)
	}
	reloaded, err := s.GetCloudflareDeploymentBinding(ctx, id.AssetID, id.Environment)
	if err != nil || reloaded == nil || *reloaded != disabled {
		t.Fatalf("configuration time lost at restart: %+v %v", reloaded, err)
	}
	enable := disabled
	enable.Enabled = true
	rebound, err := s.SaveCloudflareDeploymentBinding(ctx, enable, authorizedBinding)
	if err != nil || !rebound.ConfiguredAt.After(disabled.ConfiguredAt) {
		t.Fatalf("enable timestamp %+v %v", rebound, err)
	}
	if _, err := s.db.ExecContext(ctx, "UPDATE asset_cloudflare_deployment_bindings SET configured_at='not-a-time' WHERE revision=?", rebound.Revision); err != nil {
		t.Fatal(err)
	}
	got, err := s.GetCloudflareDeploymentBinding(ctx, id.AssetID, id.Environment)
	if err == nil || got != nil {
		t.Fatalf("invalid timestamp not rejected: %+v %v", got, err)
	}
}

func TestCloudflareDeploymentBindingContendedReadsHonorCancellation(t *testing.T) {
	s, err := NewWithPath(filepath.Join(t.TempDir(), "bindings.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	id := bindingTestIdentity(t, s, "asset")
	for _, tc := range []struct {
		name string
		read func(context.Context) error
	}{
		{"get", func(ctx context.Context) error {
			_, err := s.GetCloudflareDeploymentBinding(ctx, id.AssetID, id.Environment)
			return err
		}},
		{"list", func(ctx context.Context) error {
			_, err := s.ListCloudflareDeploymentBindings(ctx, id.AssetID, 20)
			return err
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s.mu.Lock()
			defer s.mu.Unlock()
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			done := make(chan error, 1)
			go func() { done <- tc.read(ctx) }()
			cancel()
			select {
			case err := <-done:
				if !errors.Is(err, context.Canceled) {
					t.Fatalf("read error %v", err)
				}
			case <-time.After(500 * time.Millisecond):
				t.Fatal("read remained blocked after cancellation")
			}
		})
	}
}
