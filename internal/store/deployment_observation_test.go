package store

import (
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/model"
)

func deploymentStoreFixture(t *testing.T, s *Store, asset string) model.DeploymentIdentity {
	t.Helper()
	_, err := s.db.ExecContext(t.Context(), `INSERT INTO assets (id,type,provider,account,region,native_id,environment,criticality,body_json) VALUES (?,?,?,?,?,?,?,?,?)`,
		asset, "repository", "github", "fixture-account", "unknown", "fixture/"+asset, "unknown", "unknown", "{}")
	if err != nil {
		t.Fatal(err)
	}
	return model.DeploymentIdentity{AssetID: asset, Repository: "fixture/" + asset, Environment: "production", Provider: "cloudflare", Account: "fixture-account", Target: "worker"}
}

func deploymentAttempt(id model.DeploymentIdentity, at time.Time, result model.DeploymentFetchResult) model.DeploymentFetch {
	return model.DeploymentFetch{Identity: id, FinishedAt: at, Result: result}
}

func deploymentSuccess(id model.DeploymentIdentity, at time.Time, deployment string) *model.DeploymentSnapshot {
	points := 10000
	return &model.DeploymentSnapshot{Identity: id, DeploymentID: deployment, DeployedAt: at.Add(-time.Minute), ObservedAt: at, EvidenceID: deployment, Versions: []model.DeployedVersion{{VersionID: "version", TrafficBasisPoints: &points}}}
}

func TestDeploymentObservationPersistsLatestAttemptAndHistoricalSuccess(t *testing.T) {
	path := filepath.Join(t.TempDir(), "deployment.sqlite")
	s, err := NewWithPath(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	id := deploymentStoreFixture(t, s, "asset")
	now := time.Date(2026, 12, 25, 9, 0, 0, 0, time.UTC)
	read := func(want model.DeploymentState, last string) {
		t.Helper()
		p, e := s.QueryDeploymentObservation(t.Context(), id, now, time.Hour)
		if e != nil || p.State != want || (last == "") != (p.LastSuccessful == nil) || (last != "" && p.LastSuccessful.DeploymentID != last) {
			t.Fatalf("projection %s/%s: %+v %v", want, last, p, e)
		}
	}
	read(model.DeploymentStateMissing, "")
	first := now.Add(-time.Minute * 5)
	fetch := deploymentAttempt(id, first, model.DeploymentFetchSuccess)
	if e := s.RecordDeploymentObservation(t.Context(), id, fetch, deploymentSuccess(id, first, "deployed-a"), now); e != nil {
		t.Fatal(e)
	}
	read(model.DeploymentStateValid, "deployed-a")
	empty := deploymentAttempt(id, now.Add(-2*time.Minute), model.DeploymentFetchEmpty)
	if e := s.RecordDeploymentObservation(t.Context(), id, empty, nil, now); e != nil {
		t.Fatal(e)
	}
	read(model.DeploymentStateEmpty, "deployed-a")
	failed := deploymentAttempt(id, now.Add(-time.Minute), model.DeploymentFetchFailed)
	failed.FailureKind = model.DeploymentFailureTimeout
	if e := s.RecordDeploymentObservation(t.Context(), id, failed, nil, now); e != nil {
		t.Fatal(e)
	}
	read(model.DeploymentStateFailed, "deployed-a")
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = NewWithPath(path)
	if err != nil {
		t.Fatal(err)
	}
	read(model.DeploymentStateFailed, "deployed-a")
	if e := s.RecordDeploymentObservation(t.Context(), id, failed, nil, now); e != nil {
		t.Fatalf("idempotent replay: %v", e)
	}
	failed.FailureKind = model.DeploymentFailurePermission
	if e := s.RecordDeploymentObservation(t.Context(), id, failed, nil, now); !errors.Is(e, ErrDeploymentObservationConflict) {
		t.Fatalf("equal-time conflict: %v", e)
	}
	if e := s.RecordDeploymentObservation(t.Context(), id, fetch, deploymentSuccess(id, first, "deployed-a"), now); !errors.Is(e, ErrDeploymentObservationConflict) {
		t.Fatalf("late success: %v", e)
	}
	read(model.DeploymentStateFailed, "deployed-a")
	next := deploymentAttempt(id, now, model.DeploymentFetchSuccess)
	if e := s.RecordDeploymentObservation(t.Context(), id, next, deploymentSuccess(id, now, "deployed-b"), now); e != nil {
		t.Fatal(e)
	}
	read(model.DeploymentStateValid, "deployed-b")
}

func TestDeploymentObservationExactScopeAndInvalidInputNeverMutate(t *testing.T) {
	s := New()
	t.Cleanup(func() { _ = s.Close() })
	id := deploymentStoreFixture(t, s, "asset")
	other := deploymentStoreFixture(t, s, "other")
	now := time.Date(2026, 12, 25, 9, 0, 0, 0, time.UTC)
	first := now.Add(-time.Hour)
	fetch := deploymentAttempt(id, first, model.DeploymentFetchSuccess)
	if e := s.RecordDeploymentObservation(t.Context(), id, fetch, deploymentSuccess(id, first, "original"), now); e != nil {
		t.Fatal(e)
	}
	for name, mutate := range map[string]func(*model.DeploymentIdentity){
		"repo":        func(k *model.DeploymentIdentity) { k.Repository = "fixture/other" },
		"environment": func(k *model.DeploymentIdentity) { k.Environment = "test" },
		"provider":    func(k *model.DeploymentIdentity) { k.Provider = "github" },
		"account":     func(k *model.DeploymentIdentity) { k.Account = "another" },
		"target":      func(k *model.DeploymentIdentity) { k.Target = "another" },
		"asset":       func(k *model.DeploymentIdentity) { *k = other },
	} {
		t.Run(name, func(t *testing.T) {
			k := id
			mutate(&k)
			p, e := s.QueryDeploymentObservation(t.Context(), k, now, time.Hour)
			if e != nil || p.State != model.DeploymentStateMissing || p.LastSuccessful != nil {
				t.Fatalf("scope leak: %+v %v", p, e)
			}
			if e := s.RecordDeploymentObservation(t.Context(), k, fetch, deploymentSuccess(id, first, "invalid"), now); e == nil {
				t.Fatal("accepted mismatched fetch/snapshot")
			}
		})
	}
	missing := id
	missing.AssetID = "not-present"
	if _, e := s.QueryDeploymentObservation(t.Context(), missing, now, time.Hour); !errors.Is(e, ErrDeploymentAssetMissing) {
		t.Fatalf("missing asset: %v", e)
	}
	if e := s.RecordDeploymentObservation(t.Context(), missing, deploymentAttempt(missing, now, model.DeploymentFetchEmpty), nil, now); !errors.Is(e, ErrDeploymentAssetMissing) {
		t.Fatalf("record missing asset: %v", e)
	}
	for _, invalid := range []model.DeploymentFetch{
		deploymentAttempt(id, now.Add(time.Hour), model.DeploymentFetchEmpty),
		deploymentAttempt(id, now, model.DeploymentFetchSuccess),
		deploymentAttempt(id, now, model.DeploymentFetchResult("bogus")),
	} {
		if e := s.RecordDeploymentObservation(t.Context(), id, invalid, nil, now); e == nil {
			t.Fatal("accepted invalid input")
		}
	}
	if e := s.RecordDeploymentObservation(t.Context(), id, deploymentAttempt(id, now, model.DeploymentFetchFailed), deploymentSuccess(id, now, "invalid"), now); e == nil {
		t.Fatal("failed input cannot include new snapshot")
	}
	p, e := s.QueryDeploymentObservation(t.Context(), id, now.Add(time.Minute), time.Hour)
	if e != nil || p.State != model.DeploymentStateStale || p.LastSuccessful == nil || p.LastSuccessful.DeploymentID != "original" {
		t.Fatalf("original observation changed: %+v %v", p, e)
	}
}

func TestDeploymentObservationCanonicalReplayDoesNotMutateCallerOrFindings(t *testing.T) {
	s := New()
	t.Cleanup(func() { _ = s.Close() })
	run, item := importFixture()
	if _, err := s.ImportSecurityFindings(t.Context(), run, []model.SecurityFinding{item}); err != nil {
		t.Fatal(err)
	}
	id := model.DeploymentIdentity{AssetID: item.Asset.ID, Repository: "fixture/project", Environment: "production", Provider: "cloudflare", Account: "fixture-account", Target: "worker"}
	readBody := func(query string, args ...any) string {
		t.Helper()
		var body string
		if err := s.db.QueryRowContext(t.Context(), query, args...).Scan(&body); err != nil {
			t.Fatal(err)
		}
		return body
	}
	assetBefore := readBody("SELECT body_json FROM assets WHERE id=?", id.AssetID)
	findingBefore := readBody("SELECT body_json FROM findings WHERE id=?", item.Finding.ID)
	now := time.Date(2026, 12, 25, 9, 0, 0, 0, time.UTC)
	fetch := deploymentAttempt(id, now, model.DeploymentFetchSuccess)
	snapshot := deploymentSuccess(id, now, "success")
	first, second := 4000, 6000
	snapshot.Versions = []model.DeployedVersion{{VersionID: "b", TrafficBasisPoints: &first}, {VersionID: "a", TrafficBasisPoints: &second}}
	if err := s.RecordDeploymentObservation(t.Context(), id, fetch, snapshot, now); err != nil {
		t.Fatal(err)
	}
	if snapshot.Versions[0].VersionID != "b" || *snapshot.Versions[0].TrafficBasisPoints != first {
		t.Fatal("caller version order mutated")
	}
	snapshot.Versions[0], snapshot.Versions[1] = snapshot.Versions[1], snapshot.Versions[0]
	zone := time.FixedZone("fixture-time", 9*60*60)
	snapshot.ObservedAt = snapshot.ObservedAt.In(zone)
	snapshot.DeployedAt = snapshot.DeployedAt.In(zone)
	fetch.FinishedAt = fetch.FinishedAt.In(zone)
	if err := s.RecordDeploymentObservation(t.Context(), id, fetch, snapshot, now); err != nil {
		t.Fatalf("semantic replay: %v", err)
	}
	if snapshot.ObservedAt.Location() != zone {
		t.Fatal("caller timestamp mutated")
	}
	if readBody("SELECT body_json FROM assets WHERE id=?", id.AssetID) != assetBefore || readBody("SELECT body_json FROM findings WHERE id=?", item.Finding.ID) != findingBefore {
		t.Fatal("deployment metadata changed existing asset/finding")
	}
	p, err := s.QueryDeploymentObservation(t.Context(), id, now.Add(time.Hour), time.Minute)
	if err != nil || !p.LatestFetchStale || p.State != model.DeploymentStateStale || p.LastSuccessful == nil || p.LastSuccessful.Versions[0].VersionID != "a" {
		t.Fatalf("canonical stale projection: %+v %v", p, err)
	}
}

func TestDeploymentObservationCorruptIdentityFailsClosedAndKeepsRecord(t *testing.T) {
	s := New()
	t.Cleanup(func() { _ = s.Close() })
	id := deploymentStoreFixture(t, s, "asset")
	now := time.Date(2026, 12, 25, 9, 0, 0, 0, time.UTC)
	fetch := deploymentAttempt(id, now.Add(-time.Minute), model.DeploymentFetchSuccess)
	if err := s.RecordDeploymentObservation(t.Context(), id, fetch, deploymentSuccess(id, fetch.FinishedAt, "existing"), now); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.ExecContext(t.Context(), `UPDATE asset_deployment_observations SET body_json=json_set(body_json,'$.latest_fetch.identity.target','other')`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.QueryDeploymentObservation(t.Context(), id, now, time.Minute); err == nil {
		t.Fatal("corrupt row accepted")
	}
	if err := s.RecordDeploymentObservation(t.Context(), id, deploymentAttempt(id, now, model.DeploymentFetchEmpty), nil, now); err == nil {
		t.Fatal("corrupt row overwritten")
	}
	var target string
	if err := s.db.QueryRowContext(t.Context(), `SELECT json_extract(body_json,'$.latest_fetch.identity.target') FROM asset_deployment_observations`).Scan(&target); err != nil || target != "other" {
		t.Fatalf("corrupt record not retained: %s %v", target, err)
	}
}
