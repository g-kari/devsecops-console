package model

import (
	"strings"
	"testing"
	"time"
)

func TestComposeCloudflareBuildsKeepsActiveVersionsAndSeparateOutcome(t *testing.T) {
	id, now, snap, fetch := deploymentFixture()
	snap.Versions = []DeployedVersion{{VersionID: "v1", TrafficBasisPoints: deploymentPoints(9000)}, {VersionID: "v2", TrafficBasisPoints: deploymentPoints(1000)}}
	lookup := &CloudflareBuildLookup{State: CloudflareBuildLookupSuccess, Records: map[string]CloudflareVersionBuild{
		"v1": {Identity: id, VersionID: "v1", BuildID: "build-1", SHA: strings.Repeat("a", 40), Outcome: CloudflareBuildOutcomeNonSuccess, ObservedAt: now},
		"v3": {Identity: id, VersionID: "v3", BuildID: "newest-build", SHA: strings.Repeat("b", 40), Outcome: CloudflareBuildOutcomeSuccess, ObservedAt: now},
	}}
	got, err := ComposeCloudflareDeployment(id, true, snap, fetch, nil, nil, lookup, now, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	v := got.Deployment.Projection.LastSuccessful.Versions
	if len(v) != 2 || *v[0].TrafficBasisPoints != 9000 || *v[1].TrafficBasisPoints != 1000 || v[0].CommitEvidence == nil || v[0].CommitEvidence.SHA != strings.Repeat("a", 40) || v[1].CommitEvidence != nil {
		t.Fatalf("invalid active versions: %+v", v)
	}
	if got.BuildLinks["v1"].Outcome != CloudflareBuildOutcomeNonSuccess || got.BuildLinks["v1"].State != DeploymentEnrichmentVerified || got.BuildLinks["v2"].State != DeploymentEnrichmentMissing || len(got.BuildLinks) != 2 {
		t.Fatalf("build outcome, source, or missing link lost: %+v", got.BuildLinks)
	}
	if snap.Versions[0].CommitEvidence != nil {
		t.Fatal("input was modified")
	}
	v[0].CommitEvidence.SHA = strings.Repeat("c", 40)
	if lookup.Records["v1"].SHA != strings.Repeat("a", 40) {
		t.Fatal("result aliases input")
	}
}

func TestComposeCloudflareBuildsRejectsUnboundEvidenceWithoutLosingAllocation(t *testing.T) {
	for _, name := range []string{"other asset", "other environment", "other account", "other target", "other repo", "wrong version", "future", "bad id"} {
		t.Run(name, func(t *testing.T) {
			id, now, snap, fetch := deploymentFixture()
			row := CloudflareVersionBuild{Identity: id, VersionID: "v1", BuildID: "build-1", SHA: strings.Repeat("a", 40), Outcome: CloudflareBuildOutcomeSuccess, ObservedAt: now}
			switch name {
			case "other asset":
				row.Identity.AssetID = "other"
			case "other environment":
				row.Identity.Environment = "staging"
			case "other account":
				row.Identity.Account = "other"
			case "other target":
				row.Identity.Target = "other"
			case "other repo":
				row.Identity.Repository = "other/app"
			case "wrong version":
				row.VersionID = "v2"
			case "future":
				row.ObservedAt = now.Add(time.Second)
			case "bad id":
				row.BuildID = "https://private.example"
			}
			lookup := &CloudflareBuildLookup{State: CloudflareBuildLookupSuccess, Records: map[string]CloudflareVersionBuild{"v1": row}}
			got, err := ComposeCloudflareDeployment(id, true, snap, fetch, nil, nil, lookup, now, time.Hour)
			if err != nil || got.Deployment.Projection.State != DeploymentStateValid || got.Deployment.Projection.LastSuccessful.Versions[0].CommitEvidence != nil || got.BuildLinks["v1"].State != DeploymentEnrichmentRejected || got.BuildLinks["v1"].BuildID != "" || got.Deployment.VersionCommitStates["v1"] != DeploymentEnrichmentRejected {
				t.Fatalf("invalid evidence joined or allocation lost: %+v / %v", got, err)
			}
		})
	}
}

func TestComposeCloudflareBuildsKeepsLookupAndDeploymentFailuresIndependent(t *testing.T) {
	id, now, snap, fetch := deploymentFixture()
	for _, tc := range []struct {
		name   string
		lookup *CloudflareBuildLookup
		state  CloudflareBuildLookupState
	}{
		{"not checked", nil, CloudflareBuildLookupNotChecked},
		{"failed", &CloudflareBuildLookup{State: CloudflareBuildLookupFailed}, CloudflareBuildLookupFailed},
		{"empty", &CloudflareBuildLookup{State: CloudflareBuildLookupSuccess, Records: map[string]CloudflareVersionBuild{}}, CloudflareBuildLookupSuccess},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ComposeCloudflareDeployment(id, true, snap, fetch, nil, nil, tc.lookup, now, time.Hour)
			if err != nil || got.LookupState != tc.state || got.Deployment.Projection.State != DeploymentStateValid || got.Deployment.Projection.LastSuccessful == nil {
				t.Fatalf("lookup state altered deployment: %+v / %v", got, err)
			}
		})
	}
	fetch.Result = DeploymentFetchFailed
	fetch.FinishedAt = now
	fetch.FailureKind = DeploymentFailureTimeout
	lookup := &CloudflareBuildLookup{State: CloudflareBuildLookupSuccess, Records: map[string]CloudflareVersionBuild{"v1": {Identity: id, VersionID: "v1", BuildID: "build-1", SHA: strings.Repeat("a", 40), Outcome: CloudflareBuildOutcomeSuccess, ObservedAt: now}}}
	got, err := ComposeCloudflareDeployment(id, true, snap, fetch, nil, nil, lookup, now, time.Hour)
	if err != nil || got.Deployment.Projection.State != DeploymentStateFailed || got.Deployment.Projection.LastSuccessful == nil || got.BuildLinks["v1"].State != DeploymentEnrichmentVerified {
		t.Fatalf("build success promoted failed deployment: %+v / %v", got, err)
	}
}

func TestComposeCloudflareBuildsRejectsMixedInputsAndInvalidLookup(t *testing.T) {
	id, now, snap, fetch := deploymentFixture()
	snap.Versions[0].CommitEvidence = &DeploymentCommitEvidence{Identity: id, VersionID: "v1", SHA: strings.Repeat("a", 40), EvidenceID: "other-source", ObservedAt: now}
	if _, err := ComposeCloudflareDeployment(id, true, snap, fetch, nil, nil, nil, now, time.Hour); err == nil {
		t.Fatal("pre-enriched snapshot entered the source-specific boundary")
	}
	snap.Versions[0].CommitEvidence = nil
	for _, state := range []CloudflareBuildLookupState{CloudflareBuildLookupFailed, CloudflareBuildLookupNotChecked, "invalid"} {
		bad := &CloudflareBuildLookup{State: state, Records: map[string]CloudflareVersionBuild{"v1": {}}}
		if _, err := ComposeCloudflareDeployment(id, true, snap, fetch, nil, nil, bad, now, time.Hour); err == nil {
			t.Fatalf("mixed lookup accepted: %s", state)
		}
	}
	id.Provider = "github"
	if _, err := ComposeCloudflareDeployment(id, true, nil, nil, nil, nil, nil, now, time.Hour); err == nil {
		t.Fatal("other provider accepted")
	}
}

func TestComposeCloudflareBuildsRollbackAndUnknownOutcome(t *testing.T) {
	id, now, snap, fetch := deploymentFixture()
	lookup := &CloudflareBuildLookup{State: CloudflareBuildLookupSuccess, Records: map[string]CloudflareVersionBuild{
		"v1": {Identity: id, VersionID: "v1", BuildID: "old-build", SHA: strings.Repeat("a", 40), Outcome: "not-normalized", ObservedAt: now},
		"v3": {Identity: id, VersionID: "v3", BuildID: "new-build", SHA: strings.Repeat("b", 40), Outcome: CloudflareBuildOutcomeSuccess, ObservedAt: now},
	}}
	got, err := ComposeCloudflareDeployment(id, true, snap, fetch, nil, nil, lookup, now, time.Hour)
	if err != nil || len(got.BuildLinks) != 1 || got.BuildLinks["v1"].BuildID != "old-build" || got.BuildLinks["v1"].Outcome != CloudflareBuildOutcomeUnknown || *got.Deployment.Projection.LastSuccessful.Versions[0].TrafficBasisPoints != 10000 {
		t.Fatalf("rollback overwritten by latest build or unrecognized outcome exposed: %+v / %v", got, err)
	}
	snap.Versions[0].TrafficBasisPoints = deploymentPoints(9900)
	got, err = ComposeCloudflareDeployment(id, true, snap, fetch, nil, nil, lookup, now, time.Hour)
	if err == nil || len(got.BuildLinks) != 0 || got.Deployment.Projection.LastSuccessful != nil {
		t.Fatalf("invalid core allocation returned evidence: %+v / %v", got, err)
	}
}

func TestComposeCloudflareBuildsRequiresBoundSnapshotForFailedLookup(t *testing.T) {
	id, now, _, _ := deploymentFixture()
	for _, configured := range []bool{true, false} {
		if _, err := ComposeCloudflareDeployment(id, configured, nil, nil, nil, nil, &CloudflareBuildLookup{State: CloudflareBuildLookupFailed}, now, time.Hour); err == nil {
			t.Fatalf("attempted version lookup without bound snapshot (configured=%v)", configured)
		}
		got, err := ComposeCloudflareDeployment(id, configured, nil, nil, nil, nil, nil, now, time.Hour)
		if err != nil || got.LookupState != CloudflareBuildLookupNotChecked {
			t.Fatalf("unattempted lookup should be allowed: %+v / %v", got, err)
		}
	}
}

func TestComposeCloudflareBuildsComparesExactTagWithActiveAllocation(t *testing.T) {
	id, now, snap, fetch := deploymentFixture()
	sha := strings.Repeat("a", 40)
	snap.Versions = []DeployedVersion{{VersionID: "v1", TrafficBasisPoints: deploymentPoints(9000)}, {VersionID: "v2", TrafficBasisPoints: deploymentPoints(1000)}}
	lookup := &CloudflareBuildLookup{State: CloudflareBuildLookupSuccess, Records: map[string]CloudflareVersionBuild{"v1": {Identity: id, VersionID: "v1", BuildID: "build-1", SHA: sha, Outcome: CloudflareBuildOutcomeSuccess, ObservedAt: now}}}
	release := &DeploymentRelease{Repository: id.Repository, Tag: "release-1", SHA: sha, EvidenceID: "release-1", PublishedAt: now.Add(-time.Hour), ObservedAt: now}
	tag := &DeploymentTagResolution{Repository: id.Repository, Tag: release.Tag, SHA: sha, EvidenceID: "tag-1", ObservedAt: now}
	got, err := ComposeCloudflareDeployment(id, true, snap, fetch, release, tag, lookup, now, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	c := got.Deployment.Projection.LastSuccessReleaseComparison
	if c == nil || c.State != DeploymentReleaseMatchUnknown || c.MatchingBasisPoints != 9000 || c.UnknownBasisPoints != 1000 {
		t.Fatalf("build metadata invented a release match: %+v", c)
	}
}

func TestComposeCloudflareBuildsPreservesBoundBuildWithoutCommitSHA(t *testing.T) {
	for _, tc := range []struct {
		sha   string
		state DeploymentEnrichmentState
	}{{"", DeploymentEnrichmentMissing}, {"invalid", DeploymentEnrichmentRejected}} {
		t.Run(string(tc.state), func(t *testing.T) {
			id, now, snap, fetch := deploymentFixture()
			lookup := &CloudflareBuildLookup{State: CloudflareBuildLookupSuccess, Records: map[string]CloudflareVersionBuild{"v1": {Identity: id, VersionID: "v1", BuildID: "build-1", SHA: tc.sha, Outcome: CloudflareBuildOutcomeNonSuccess, ObservedAt: now}}}
			got, err := ComposeCloudflareDeployment(id, true, snap, fetch, nil, nil, lookup, now, time.Hour)
			if err != nil {
				t.Fatal(err)
			}
			if got.BuildLinks["v1"].BuildID != "build-1" || got.BuildLinks["v1"].State != DeploymentEnrichmentVerified || got.BuildLinks["v1"].Outcome != CloudflareBuildOutcomeNonSuccess || got.Deployment.VersionCommitStates["v1"] != tc.state || got.Deployment.Projection.LastSuccessful.Versions[0].CommitEvidence != nil {
				t.Fatalf("build association lost or commit inferred: %+v", got)
			}
		})
	}
}
