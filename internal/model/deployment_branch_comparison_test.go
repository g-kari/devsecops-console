package model

import (
	"testing"
	"time"
)

func TestDeploymentBranchComparison(t *testing.T) {
	now := time.Date(2026, 12, 26, 2, 0, 0, 0, time.UTC)
	id := DeploymentIdentity{AssetID: "asset-one", Repository: "example/repository", Environment: "prod", Provider: "cloudflare", Account: "acct", Target: "worker"}
	shaA := "1111111111111111111111111111111111111111"
	shaB := "2222222222222222222222222222222222222222"
	newInput := func() DeploymentBranchComparisonInput {
		all, zero := 10000, 0
		return DeploymentBranchComparisonInput{
			Identity: id, Configured: true,
			Snapshot: &DeploymentSnapshot{Identity: id, DeploymentID: "dep-one", DeployedAt: now.Add(-10 * time.Minute), ObservedAt: now.Add(-time.Minute), EvidenceID: "snapshot-one", Versions: []DeployedVersion{
				{VersionID: "v1", TrafficBasisPoints: &all}, {VersionID: "v0", TrafficBasisPoints: &zero},
			}},
			Fetch:       &DeploymentFetch{Identity: id, FinishedAt: now.Add(-time.Minute), Result: DeploymentFetchSuccess},
			Expected:    &DeploymentBranchExpectation{Identity: id, Branch: "dev/worker"},
			LookupState: CloudflareBuildLookupSuccess,
			Builds: map[string]DeploymentBuildBranchEvidence{
				"v1": {Build: CloudflareVersionBuild{Identity: id, VersionID: "v1", BuildID: "build-one", SHA: shaA, Outcome: CloudflareBuildOutcomeSuccess, ObservedAt: now.Add(-time.Minute)}, Branch: "dev/worker"},
			},
			ConfiguredHead: &DeploymentBranchHeadEvidence{Repository: id.Repository, Branch: "dev/worker", SHA: shaA, EvidenceID: "head-dev", ObservedAt: now.Add(-time.Minute)},
			DefaultHead:    &DeploymentBranchHeadEvidence{Repository: id.Repository, Branch: "main", SHA: shaB, EvidenceID: "head-main", ObservedAt: now.Add(-time.Minute)},
		}
	}
	cases := []struct {
		name                string
		change              func(*DeploymentBranchComparisonInput)
		state               DeploymentState
		build, branch, head DeploymentBranchResult
	}{
		{"nondefault configured branch matches", nil, DeploymentStateValid, DeploymentBranchVerified, DeploymentBranchMatch, DeploymentBranchMatch},
		{"different SHA is not an age judgment", func(in *DeploymentBranchComparisonInput) {
			in.ConfiguredHead.SHA = shaB
		}, DeploymentStateValid, DeploymentBranchVerified, DeploymentBranchMatch, DeploymentBranchDifferent},
		{"different branch same SHA remains separate", func(in *DeploymentBranchComparisonInput) {
			b := in.Builds["v1"]
			b.Branch = "main"
			in.Builds["v1"] = b
		}, DeploymentStateValid, DeploymentBranchVerified, DeploymentBranchDifferent, DeploymentBranchMatch},
		{"missing expected no default fallback", func(in *DeploymentBranchComparisonInput) {
			in.Expected = nil
		}, DeploymentStateValid, DeploymentBranchVerified, DeploymentBranchUnknown, DeploymentBranchUnknown},
		{"other expected environment", func(in *DeploymentBranchComparisonInput) {
			in.Expected.Identity.Environment = "stage"
		}, DeploymentStateValid, DeploymentBranchVerified, DeploymentBranchUnknown, DeploymentBranchUnknown},
		{"other expected repository", func(in *DeploymentBranchComparisonInput) {
			in.Expected.Identity.Repository = "other/repo"
		}, DeploymentStateValid, DeploymentBranchVerified, DeploymentBranchUnknown, DeploymentBranchUnknown},
		{"missing configured head no default fallback", func(in *DeploymentBranchComparisonInput) {
			in.ConfiguredHead = nil
			in.DefaultHead.SHA = shaA
		}, DeploymentStateValid, DeploymentBranchVerified, DeploymentBranchMatch, DeploymentBranchUnknown},
		{"wrong head branch", func(in *DeploymentBranchComparisonInput) {
			in.ConfiguredHead.Branch = "main"
		}, DeploymentStateValid, DeploymentBranchVerified, DeploymentBranchMatch, DeploymentBranchUnknown},
		{"wrong head repository", func(in *DeploymentBranchComparisonInput) {
			in.ConfiguredHead.Repository = "other/repo"
		}, DeploymentStateValid, DeploymentBranchVerified, DeploymentBranchMatch, DeploymentBranchUnknown},
		{"stale configured head", func(in *DeploymentBranchComparisonInput) {
			in.ConfiguredHead.ObservedAt = now.Add(-2 * time.Hour)
		}, DeploymentStateValid, DeploymentBranchVerified, DeploymentBranchMatch, DeploymentBranchUnknown},
		{"future configured head", func(in *DeploymentBranchComparisonInput) {
			in.ConfiguredHead.ObservedAt = now.Add(time.Second)
		}, DeploymentStateValid, DeploymentBranchVerified, DeploymentBranchMatch, DeploymentBranchUnknown},
		{"missing observed branch", func(in *DeploymentBranchComparisonInput) {
			b := in.Builds["v1"]
			b.Branch = ""
			in.Builds["v1"] = b
		}, DeploymentStateValid, DeploymentBranchVerified, DeploymentBranchUnknown, DeploymentBranchMatch},
		{"missing SHA", func(in *DeploymentBranchComparisonInput) {
			b := in.Builds["v1"]
			b.Build.SHA = ""
			in.Builds["v1"] = b
		}, DeploymentStateValid, DeploymentBranchVerified, DeploymentBranchMatch, DeploymentBranchUnknown},
		{"lookup failed", func(in *DeploymentBranchComparisonInput) {
			in.LookupState = CloudflareBuildLookupFailed
			in.Builds = nil
		}, DeploymentStateValid, DeploymentBranchUnknown, DeploymentBranchUnknown, DeploymentBranchUnknown},
		{"lookup not checked", func(in *DeploymentBranchComparisonInput) {
			in.LookupState = CloudflareBuildLookupNotChecked
			in.Builds = nil
		}, DeploymentStateValid, DeploymentBranchUnknown, DeploymentBranchUnknown, DeploymentBranchUnknown},
		{"lookup success empty", func(in *DeploymentBranchComparisonInput) {
			in.Builds = nil
		}, DeploymentStateValid, DeploymentBranchUnknown, DeploymentBranchUnknown, DeploymentBranchUnknown},
		{"invalid observed branch", func(in *DeploymentBranchComparisonInput) {
			b := in.Builds["v1"]
			b.Branch = "refs/heads/dev/worker"
			in.Builds["v1"] = b
		}, DeploymentStateValid, DeploymentBranchVerified, DeploymentBranchUnknown, DeploymentBranchMatch},
		{"invalid SHA", func(in *DeploymentBranchComparisonInput) {
			b := in.Builds["v1"]
			b.Build.SHA = "not-a-sha"
			in.Builds["v1"] = b
		}, DeploymentStateValid, DeploymentBranchVerified, DeploymentBranchMatch, DeploymentBranchUnknown},
		{"existing same SHA evidence agrees", func(in *DeploymentBranchComparisonInput) {
			in.Snapshot.Versions[0].CommitEvidence = &DeploymentCommitEvidence{Identity: id, VersionID: "v1", SHA: shaA, EvidenceID: "previous-build", ObservedAt: now.Add(-time.Minute)}
		}, DeploymentStateValid, DeploymentBranchVerified, DeploymentBranchMatch, DeploymentBranchMatch},
		{"existing contradictory SHA evidence rejects build projection", func(in *DeploymentBranchComparisonInput) {
			in.Snapshot.Versions[0].CommitEvidence = &DeploymentCommitEvidence{Identity: id, VersionID: "v1", SHA: shaB, EvidenceID: "previous-build", ObservedAt: now.Add(-time.Minute)}
		}, DeploymentStateValid, DeploymentBranchRejected, DeploymentBranchUnknown, DeploymentBranchUnknown},
		{"existing SHA evidence does not supply missing build SHA", func(in *DeploymentBranchComparisonInput) {
			in.Snapshot.Versions[0].CommitEvidence = &DeploymentCommitEvidence{Identity: id, VersionID: "v1", SHA: shaA, EvidenceID: "previous-build", ObservedAt: now.Add(-time.Minute)}
			b := in.Builds["v1"]
			b.Build.SHA = ""
			in.Builds["v1"] = b
		}, DeploymentStateValid, DeploymentBranchVerified, DeploymentBranchMatch, DeploymentBranchUnknown},
		{"wrong build environment", func(in *DeploymentBranchComparisonInput) {
			b := in.Builds["v1"]
			b.Build.Identity.Environment = "stage"
			in.Builds["v1"] = b
		}, DeploymentStateValid, DeploymentBranchRejected, DeploymentBranchUnknown, DeploymentBranchUnknown},
		{"wrong build repository", func(in *DeploymentBranchComparisonInput) {
			b := in.Builds["v1"]
			b.Build.Identity.Repository = "other/repo"
			in.Builds["v1"] = b
		}, DeploymentStateValid, DeploymentBranchRejected, DeploymentBranchUnknown, DeploymentBranchUnknown},
		{"wrong build version", func(in *DeploymentBranchComparisonInput) {
			b := in.Builds["v1"]
			b.Build.VersionID = "v0"
			in.Builds["v1"] = b
		}, DeploymentStateValid, DeploymentBranchRejected, DeploymentBranchUnknown, DeploymentBranchUnknown},
		{"non-success build outcome", func(in *DeploymentBranchComparisonInput) {
			b := in.Builds["v1"]
			b.Build.Outcome = CloudflareBuildOutcomeNonSuccess
			in.Builds["v1"] = b
		}, DeploymentStateValid, DeploymentBranchUnknown, DeploymentBranchUnknown, DeploymentBranchUnknown},
		{"stale build evidence", func(in *DeploymentBranchComparisonInput) {
			b := in.Builds["v1"]
			b.Build.ObservedAt = now.Add(-2 * time.Hour)
			in.Builds["v1"] = b
		}, DeploymentStateValid, DeploymentBranchStale, DeploymentBranchUnknown, DeploymentBranchUnknown},
		{"future build evidence", func(in *DeploymentBranchComparisonInput) {
			b := in.Builds["v1"]
			b.Build.ObservedAt = now.Add(time.Second)
			in.Builds["v1"] = b
		}, DeploymentStateValid, DeploymentBranchRejected, DeploymentBranchUnknown, DeploymentBranchUnknown},
		{"stale snapshot", func(in *DeploymentBranchComparisonInput) {
			in.Snapshot.ObservedAt = now.Add(-2 * time.Hour)
			in.Snapshot.DeployedAt = now.Add(-3 * time.Hour)
			in.Fetch.FinishedAt = in.Snapshot.ObservedAt
		}, DeploymentStateStale, DeploymentBranchUnknown, DeploymentBranchUnknown, DeploymentBranchUnknown},
		{"later failed fetch", func(in *DeploymentBranchComparisonInput) {
			in.Fetch.FinishedAt = now
			in.Fetch.Result = DeploymentFetchFailed
		}, DeploymentStateFailed, DeploymentBranchUnknown, DeploymentBranchUnknown, DeploymentBranchUnknown},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			in := newInput()
			if tc.change != nil {
				tc.change(&in)
			}
			result, err := ProjectDeploymentBranchComparison(in, now, time.Hour)
			if err != nil {
				t.Fatal(err)
			}
			first, ok := result.Versions["v1"]
			if !ok || result.DeploymentState != tc.state || first.BuildState != tc.build || first.BranchMatch != tc.branch || first.HeadMatch != tc.head || first.Allocation != 10000 {
				t.Fatalf("unexpected result: %#v %#v", result, first)
			}
			zero, ok := result.Versions["v0"]
			if !ok || zero.Allocation != 0 || zero.BranchMatch != DeploymentBranchUnknown || zero.HeadMatch != DeploymentBranchUnknown {
				t.Fatalf("unexpected zero allocation: %#v", zero)
			}
			if (tc.build == DeploymentBranchRejected || tc.build == DeploymentBranchStale) && (first.BuildSHA != "" || first.ObservedBranch != "") {
				t.Fatal("untrusted metadata leaked")
			}
			if result.LookupState != in.LookupState {
				t.Fatal("lookup provenance lost")
			}
			if tc.name == "stale configured head" && result.ConfiguredHeadState != DeploymentBranchStale {
				t.Fatal("stale head provenance lost")
			}
			if tc.name == "wrong head repository" && result.ConfiguredHeadState != DeploymentBranchRejected {
				t.Fatal("unbound head was not rejected")
			}
			if tc.name == "missing configured head no default fallback" && result.ConfiguredHeadState != DeploymentBranchUnknown {
				t.Fatal("missing configured head provenance lost")
			}
			if tc.name == "nondefault configured branch matches" && (result.DefaultHead == nil || result.DefaultHead.Branch != "main" || result.DefaultHead.SHA != shaB || first.BuildSHA != shaA || first.ObservedBranch != "dev/worker") {
				t.Fatal("independent references lost")
			}
		})
	}
	in := newInput()
	in.Snapshot.Identity.Environment = "other"
	if _, err := ProjectDeploymentBranchComparison(in, now, time.Hour); err == nil {
		t.Fatal("invalid snapshot accepted")
	}
	in = newInput()
	in.LookupState = CloudflareBuildLookupFailed
	if _, err := ProjectDeploymentBranchComparison(in, now, time.Hour); err == nil {
		t.Fatal("contradictory lookup accepted")
	}
	in = newInput()
	in.DefaultHead.Repository = "other/repo"
	res, err := ProjectDeploymentBranchComparison(in, now, time.Hour)
	if err != nil || res.DefaultHead != nil || res.DefaultHeadState != DeploymentBranchRejected || res.Versions["v1"].HeadMatch != DeploymentBranchMatch {
		t.Fatal("invalid default reference affected configured comparison")
	}
}
