package model

import (
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestComposeDeploymentPreservesAllocationWhenOptionalEvidenceRejected(t *testing.T) {
	id, now, snapshot, fetch := deploymentFixture()
	a := strings.Repeat("a", 40)
	snapshot.Versions = []DeployedVersion{
		{VersionID: "v1", TrafficBasisPoints: deploymentPoints(9000), CommitEvidence: &DeploymentCommitEvidence{Identity: id, VersionID: "v1", SHA: a, EvidenceID: "source-1", ObservedAt: snapshot.ObservedAt}},
		{VersionID: "v2", TrafficBasisPoints: deploymentPoints(1000), CommitEvidence: &DeploymentCommitEvidence{Identity: id, VersionID: "v2", SHA: "not-a-sha", EvidenceID: "source-2", ObservedAt: snapshot.ObservedAt}},
	}
	release := &DeploymentRelease{Repository: id.Repository, Tag: "v1", SHA: a, EvidenceID: "release-1", PublishedAt: now.Add(-time.Hour), ObservedAt: now.Add(-time.Second)}
	proof := &DeploymentTagResolution{Repository: id.Repository, Tag: release.Tag, SHA: a, EvidenceID: "tag-1", ObservedAt: release.ObservedAt}
	before := *snapshot.Versions[1].CommitEvidence
	if _, err := ProjectDeployment(id, true, snapshot, fetch, release, now, time.Hour); err == nil {
		t.Fatal("strict projection must still reject malformed evidence")
	}
	got, err := ComposeDeploymentObservation(id, true, snapshot, fetch, release, proof, now, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if got.Projection.State != DeploymentStateValid || got.Projection.LastSuccessful == nil {
		t.Fatalf("deployment disappeared: %+v", got)
	}
	versions := got.Projection.LastSuccessful.Versions
	if len(versions) != 2 || *versions[0].TrafficBasisPoints != 9000 || *versions[1].TrafficBasisPoints != 1000 || versions[0].CommitEvidence == nil || versions[1].CommitEvidence != nil {
		t.Fatalf("allocation/evidence: %+v", versions)
	}
	if got.VersionCommitStates["v1"] != DeploymentEnrichmentVerified || got.VersionCommitStates["v2"] != DeploymentEnrichmentRejected || got.ReleaseCommitState != DeploymentEnrichmentVerified || got.ReleaseTagEvidence == nil {
		t.Fatalf("states: %+v", got)
	}
	c := got.Projection.LastSuccessReleaseComparison
	if c == nil || c.State != DeploymentReleaseMatchUnknown || c.MatchingBasisPoints != 9000 || c.UnknownBasisPoints != 1000 {
		t.Fatalf("comparison: %+v", c)
	}
	if !reflect.DeepEqual(*snapshot.Versions[1].CommitEvidence, before) {
		t.Fatal("input modified")
	}
	got.Projection.LastSuccessful.Versions[0].CommitEvidence.SHA = strings.Repeat("b", 40)
	got.ReleaseTagEvidence.SHA = strings.Repeat("c", 40)
	if snapshot.Versions[0].CommitEvidence.SHA != a || proof.SHA != a {
		t.Fatal("composition aliases inputs")
	}
}

func TestComposeDeploymentNeverSubstitutesUnresolvedReleaseTag(t *testing.T) {
	for _, name := range []string{"missing", "different tag", "different repo", "malformed sha", "future", "pre-publication", "invalid evidence"} {
		t.Run(name, func(t *testing.T) {
			id, now, snap, fetch := deploymentFixture()
			a := strings.Repeat("a", 40)
			rel := &DeploymentRelease{Repository: id.Repository, Tag: "v2", SHA: a, EvidenceID: "release-2", PublishedAt: now.Add(-time.Hour), ObservedAt: now.Add(-time.Second)}
			proof := &DeploymentTagResolution{Repository: id.Repository, Tag: rel.Tag, SHA: a, EvidenceID: "tag-2", ObservedAt: rel.ObservedAt}
			want := DeploymentEnrichmentRejected
			switch name {
			case "missing":
				proof = nil
				want = DeploymentEnrichmentMissing
			case "different tag":
				proof.Tag = "main"
			case "different repo":
				proof.Repository = "other/repo"
			case "malformed sha":
				proof.SHA = "bad"
			case "future":
				proof.ObservedAt = now.Add(time.Second)
			case "pre-publication":
				proof.ObservedAt = rel.PublishedAt.Add(-time.Second)
			case "invalid evidence":
				proof.EvidenceID = "https://invalid.example"
			}
			got, err := ComposeDeploymentObservation(id, true, snap, fetch, rel, proof, now, time.Hour)
			if err != nil {
				t.Fatal(err)
			}
			if got.Projection.State != DeploymentStateValid || got.Projection.LatestRelease == nil || got.Projection.LatestRelease.Tag != "v2" || got.Projection.LatestRelease.SHA != "" || got.Projection.LastSuccessReleaseComparison != nil || got.ReleaseCommitState != want || got.ReleaseTagEvidence != nil {
				t.Fatalf("unverified tag evidence adopted or deployment lost: %+v", got)
			}
		})
	}
}

func TestComposeDeploymentDoesNotPromoteFailedFetchOrRepairCore(t *testing.T) {
	id, now, snap, fetch := deploymentFixture()
	snap.Versions[0].CommitEvidence = &DeploymentCommitEvidence{Identity: id, VersionID: "v1", SHA: strings.Repeat("a", 40), EvidenceID: "source-1", ObservedAt: snap.ObservedAt}
	fetch.Result = DeploymentFetchFailed
	fetch.FinishedAt = now
	fetch.FailureKind = DeploymentFailureTimeout
	got, err := ComposeDeploymentObservation(id, true, snap, fetch, nil, nil, now, time.Hour)
	if err != nil || got.Projection.State != DeploymentStateFailed || got.Projection.LastSuccessful == nil || got.VersionCommitStates["v1"] != DeploymentEnrichmentVerified {
		t.Fatalf("failure promoted or version lost: %+v %v", got, err)
	}
	for _, name := range []string{"traffic", "duplicate", "binding"} {
		t.Run(name, func(t *testing.T) {
			id, now, snap, fetch := deploymentFixture()
			switch name {
			case "traffic":
				snap.Versions[0].TrafficBasisPoints = deploymentPoints(9000)
			case "duplicate":
				snap.Versions = []DeployedVersion{{VersionID: "v1", TrafficBasisPoints: deploymentPoints(9000)}, {VersionID: "v1", TrafficBasisPoints: deploymentPoints(1000)}}
			case "binding":
				snap.Identity.AssetID = "other"
			}
			got, err := ComposeDeploymentObservation(id, true, snap, fetch, nil, nil, now, time.Hour)
			if err == nil || got.Projection.LastSuccessful != nil || len(got.VersionCommitStates) != 0 {
				t.Fatalf("core invalid accepted: %+v %v", got, err)
			}
		})
	}
}

func TestComposeDeploymentRejectsCrossVersionEvidenceWithoutLeakingIt(t *testing.T) {
	for _, name := range []string{"other asset", "other environment", "other version", "future", "missing"} {
		t.Run(name, func(t *testing.T) {
			id, now, snap, fetch := deploymentFixture()
			ev := &DeploymentCommitEvidence{Identity: id, VersionID: "v1", SHA: strings.Repeat("a", 40), EvidenceID: "source-1", ObservedAt: snap.ObservedAt}
			want := DeploymentEnrichmentRejected
			switch name {
			case "other asset":
				ev.Identity.AssetID = "other"
			case "other environment":
				ev.Identity.Environment = "staging"
			case "other version":
				ev.VersionID = "v2"
			case "future":
				ev.ObservedAt = now.Add(time.Second)
			case "missing":
				ev = nil
				want = DeploymentEnrichmentMissing
			}
			snap.Versions[0].CommitEvidence = ev
			got, err := ComposeDeploymentObservation(id, true, snap, fetch, nil, nil, now, time.Hour)
			if err != nil || got.Projection.LastSuccessful == nil || got.Projection.LastSuccessful.Versions[0].CommitEvidence != nil || got.VersionCommitStates["v1"] != want {
				t.Fatalf("optional evidence incorrectly joined: %+v %v", got, err)
			}
		})
	}
}
