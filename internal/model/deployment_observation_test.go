package model

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"
)

func deploymentPoints(n int) *int { return &n }

func deploymentFixture() (DeploymentIdentity, time.Time, *DeploymentSnapshot, *DeploymentFetch) {
	identity := DeploymentIdentity{
		AssetID: "asset-1", Repository: "example/app", Environment: "production",
		Provider: "cloudflare", Account: "account-1", Target: "worker-1",
	}
	now := time.Date(2026, 12, 25, 1, 0, 0, 0, time.UTC)
	at := now.Add(-time.Minute)
	snapshot := &DeploymentSnapshot{
		Identity: identity, DeploymentID: "deployment-1", DeployedAt: at.Add(-time.Minute), ObservedAt: at, EvidenceID: "record-1",
		Versions: []DeployedVersion{{VersionID: "v1", TrafficBasisPoints: deploymentPoints(10000)}},
	}
	fetch := &DeploymentFetch{Identity: identity, FinishedAt: at, Result: DeploymentFetchSuccess}
	return identity, now, snapshot, fetch
}

func TestDeploymentProjectionSeparatesReleaseAndDeployedVersions(t *testing.T) {
	id, now, snapshot, fetch := deploymentFixture()
	snapshot.Versions = []DeployedVersion{
		{VersionID: "v2", TrafficBasisPoints: deploymentPoints(1000)},
		{VersionID: "v1", TrafficBasisPoints: deploymentPoints(9000), CommitEvidence: &DeploymentCommitEvidence{
			Identity: id, VersionID: "v1", SHA: strings.Repeat("a", 40),
			EvidenceID: "build-1", ObservedAt: snapshot.ObservedAt,
		}},
	}
	release := &DeploymentRelease{
		Repository: id.Repository, Tag: "v3", SHA: strings.Repeat("b", 40),
		PublishedAt: now.Add(-2 * time.Hour), ObservedAt: now.Add(-time.Second), EvidenceID: "release-3",
	}
	before := snapshot.Versions[0]
	got, err := ProjectDeployment(id, true, snapshot, fetch, release, now, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if got.State != DeploymentStateValid || got.LastSuccessStale || got.LatestFetch.Result != DeploymentFetchSuccess {
		t.Fatalf("unexpected state: %+v", got)
	}
	v := got.LastSuccessful.Versions
	if len(v) != 2 || v[0].VersionID != "v1" || v[0].TrafficBasisPoints == nil || *v[0].TrafficBasisPoints != 9000 || v[1].VersionID != "v2" || v[1].TrafficBasisPoints == nil || *v[1].TrafficBasisPoints != 1000 {
		t.Fatalf("wrong deployment versions: %+v", v)
	}
	if v[0].CommitEvidence == nil || v[0].CommitEvidence.SHA != strings.Repeat("a", 40) || v[1].CommitEvidence != nil || got.LatestRelease.Tag != "v3" {
		t.Fatalf("release or explicit SHA evidence lost or falsely inferred: %+v", got)
	}
	if !reflect.DeepEqual(snapshot.Versions[0], before) {
		t.Fatal("projection mutated input")
	}
	*v[0].TrafficBasisPoints = 10000
	v[0].CommitEvidence.SHA = strings.Repeat("c", 40)
	got.LatestFetch.Result = DeploymentFetchFailed
	got.LatestRelease.Tag = "changed"
	if *snapshot.Versions[1].TrafficBasisPoints != 9000 || snapshot.Versions[1].CommitEvidence.SHA != strings.Repeat("a", 40) || fetch.Result != DeploymentFetchSuccess || release.Tag != "v3" {
		t.Fatal("projection aliases caller-owned evidence")
	}
}

func TestDeploymentProjectionStateAndFreshness(t *testing.T) {
	tests := []struct {
		name                                              string
		configured, hasSnapshot, hasFetch, failure, stale bool
		want                                              DeploymentState
	}{
		{name: "unconfigured", want: DeploymentStateUnconfigured},
		{name: "not fetched", configured: true, want: DeploymentStateMissing},
		{name: "failed without successful data", configured: true, hasFetch: true, failure: true, want: DeploymentStateFailed},
		{name: "fresh observation", configured: true, hasSnapshot: true, hasFetch: true, want: DeploymentStateValid},
		{name: "expired observation", configured: true, hasSnapshot: true, hasFetch: true, stale: true, want: DeploymentStateStale},
		{name: "failed with fresh previous observation", configured: true, hasSnapshot: true, hasFetch: true, failure: true, want: DeploymentStateFailed},
		{name: "failed with expired previous observation", configured: true, hasSnapshot: true, hasFetch: true, failure: true, stale: true, want: DeploymentStateFailed},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			id, now, snapshot, fetch := deploymentFixture()
			if tt.stale {
				snapshot.ObservedAt = now.Add(-2 * time.Hour)
				snapshot.DeployedAt = snapshot.ObservedAt.Add(-time.Minute)
				fetch.FinishedAt = snapshot.ObservedAt
			}
			if tt.failure {
				fetch.Result = DeploymentFetchFailed
				fetch.FinishedAt = now
			}
			if !tt.hasSnapshot {
				snapshot = nil
			}
			if !tt.hasFetch {
				fetch = nil
			}
			got, err := ProjectDeployment(id, tt.configured, snapshot, fetch, nil, now, time.Hour)
			if err != nil {
				t.Fatal(err)
			}
			if got.State != tt.want || got.LastSuccessStale != tt.stale || (got.LastSuccessful != nil) != tt.hasSnapshot || (got.LatestFetch != nil) != tt.hasFetch {
				t.Fatalf("got %+v, want state %s and retained evidence", got, tt.want)
			}
		})
	}
}

func TestDeploymentProjectionAllocationsAreExact(t *testing.T) {
	tests := []struct {
		name     string
		versions []DeployedVersion
		valid    bool
	}{
		{"zero-and-one-hundred", []DeployedVersion{{VersionID: "v1", TrafficBasisPoints: deploymentPoints(0)}, {VersionID: "v2", TrafficBasisPoints: deploymentPoints(10000)}}, true},
		{"fractional", []DeployedVersion{{VersionID: "v1", TrafficBasisPoints: deploymentPoints(3333)}, {VersionID: "v2", TrafficBasisPoints: deploymentPoints(6667)}}, true},
		{"empty", nil, false},
		{"missing-allocation", []DeployedVersion{{VersionID: "v1", TrafficBasisPoints: deploymentPoints(10000)}, {VersionID: "v2"}}, false},
		{"negative", []DeployedVersion{{VersionID: "v1", TrafficBasisPoints: deploymentPoints(-1)}, {VersionID: "v2", TrafficBasisPoints: deploymentPoints(10001)}}, false},
		{"over100", []DeployedVersion{{VersionID: "v1", TrafficBasisPoints: deploymentPoints(10001)}}, false},
		{"incomplete", []DeployedVersion{{VersionID: "v1", TrafficBasisPoints: deploymentPoints(9999)}}, false},
		{"excess", []DeployedVersion{{VersionID: "v1", TrafficBasisPoints: deploymentPoints(9000)}, {VersionID: "v2", TrafficBasisPoints: deploymentPoints(1001)}}, false},
		{"duplicate", []DeployedVersion{{VersionID: "v1", TrafficBasisPoints: deploymentPoints(5000)}, {VersionID: "v1", TrafficBasisPoints: deploymentPoints(5000)}}, false},
		{"missing-id", []DeployedVersion{{VersionID: "", TrafficBasisPoints: deploymentPoints(10000)}}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			id, now, snapshot, fetch := deploymentFixture()
			snapshot.Versions = tt.versions
			got, err := ProjectDeployment(id, true, snapshot, fetch, nil, now, time.Hour)
			if (err == nil) != tt.valid {
				t.Fatalf("valid=%v got %+v, err=%v", tt.valid, got, err)
			}
			if err != nil && got.LastSuccessful != nil {
				t.Fatal("malformed observation was retained")
			}
		})
	}
}

func TestDeploymentProjectionRejectsMixedOrInvalidEvidence(t *testing.T) {
	tests := []struct {
		name  string
		alter func(*DeploymentIdentity, *DeploymentSnapshot, *DeploymentFetch, *DeploymentRelease, time.Time)
	}{
		{"asset", func(_ *DeploymentIdentity, s *DeploymentSnapshot, _ *DeploymentFetch, _ *DeploymentRelease, _ time.Time) {
			s.Identity.AssetID = "other"
		}},
		{"repository", func(_ *DeploymentIdentity, s *DeploymentSnapshot, _ *DeploymentFetch, _ *DeploymentRelease, _ time.Time) {
			s.Identity.Repository = "example/other"
		}},
		{"environment", func(_ *DeploymentIdentity, s *DeploymentSnapshot, _ *DeploymentFetch, _ *DeploymentRelease, _ time.Time) {
			s.Identity.Environment = "staging"
		}},
		{"provider", func(_ *DeploymentIdentity, s *DeploymentSnapshot, _ *DeploymentFetch, _ *DeploymentRelease, _ time.Time) {
			s.Identity.Provider = "other"
		}},
		{"account", func(_ *DeploymentIdentity, s *DeploymentSnapshot, _ *DeploymentFetch, _ *DeploymentRelease, _ time.Time) {
			s.Identity.Account = "other"
		}},
		{"target", func(_ *DeploymentIdentity, s *DeploymentSnapshot, _ *DeploymentFetch, _ *DeploymentRelease, _ time.Time) {
			s.Identity.Target = "other"
		}},
		{"fetch-identity", func(_ *DeploymentIdentity, _ *DeploymentSnapshot, f *DeploymentFetch, _ *DeploymentRelease, _ time.Time) {
			f.Identity.Environment = "staging"
		}},
		{"missing-target", func(id *DeploymentIdentity, s *DeploymentSnapshot, f *DeploymentFetch, _ *DeploymentRelease, _ time.Time) {
			id.Target = ""
			s.Identity = *id
			f.Identity = *id
		}},
		{"snapshot-future", func(_ *DeploymentIdentity, s *DeploymentSnapshot, f *DeploymentFetch, _ *DeploymentRelease, now time.Time) {
			s.ObservedAt = now.Add(time.Second)
			f.FinishedAt = s.ObservedAt
		}},
		{"fetch-future", func(_ *DeploymentIdentity, _ *DeploymentSnapshot, f *DeploymentFetch, _ *DeploymentRelease, now time.Time) {
			f.Result = DeploymentFetchFailed
			f.FinishedAt = now.Add(time.Second)
		}},
		{"fetch-earlier", func(_ *DeploymentIdentity, s *DeploymentSnapshot, f *DeploymentFetch, _ *DeploymentRelease, _ time.Time) {
			f.Result = DeploymentFetchFailed
			f.FinishedAt = s.ObservedAt.Add(-time.Second)
		}},
		{"failure-same-time", func(_ *DeploymentIdentity, _ *DeploymentSnapshot, f *DeploymentFetch, _ *DeploymentRelease, _ time.Time) {
			f.Result = DeploymentFetchFailed
		}},
		{"success-time-mismatch", func(_ *DeploymentIdentity, s *DeploymentSnapshot, f *DeploymentFetch, _ *DeploymentRelease, _ time.Time) {
			f.FinishedAt = s.ObservedAt.Add(time.Second)
		}},
		{"bad-result", func(_ *DeploymentIdentity, _ *DeploymentSnapshot, f *DeploymentFetch, _ *DeploymentRelease, _ time.Time) {
			f.Result = "partial"
		}},
		{"missing-reference", func(_ *DeploymentIdentity, s *DeploymentSnapshot, _ *DeploymentFetch, _ *DeploymentRelease, _ time.Time) {
			s.EvidenceID = ""
		}},
		{"commit-other-version", func(id *DeploymentIdentity, s *DeploymentSnapshot, _ *DeploymentFetch, _ *DeploymentRelease, _ time.Time) {
			s.Versions[0].CommitEvidence = &DeploymentCommitEvidence{Identity: *id, VersionID: "other", SHA: strings.Repeat("a", 40), EvidenceID: "build-1", ObservedAt: s.ObservedAt}
		}},
		{"commit-other-asset", func(id *DeploymentIdentity, s *DeploymentSnapshot, _ *DeploymentFetch, _ *DeploymentRelease, _ time.Time) {
			other := *id
			other.AssetID = "other"
			s.Versions[0].CommitEvidence = &DeploymentCommitEvidence{Identity: other, VersionID: "v1", SHA: strings.Repeat("a", 40), EvidenceID: "build-1", ObservedAt: s.ObservedAt}
		}},
		{"commit-invalid-sha", func(id *DeploymentIdentity, s *DeploymentSnapshot, _ *DeploymentFetch, _ *DeploymentRelease, _ time.Time) {
			s.Versions[0].CommitEvidence = &DeploymentCommitEvidence{Identity: *id, VersionID: "v1", SHA: "unknown", EvidenceID: "build-1", ObservedAt: s.ObservedAt}
		}},
		{"commit-evidence-future", func(id *DeploymentIdentity, s *DeploymentSnapshot, _ *DeploymentFetch, _ *DeploymentRelease, now time.Time) {
			s.Versions[0].CommitEvidence = &DeploymentCommitEvidence{Identity: *id, VersionID: "v1", SHA: strings.Repeat("a", 40), EvidenceID: "build-1", ObservedAt: now.Add(time.Second)}
		}},
		{"release-other-repo", func(_ *DeploymentIdentity, _ *DeploymentSnapshot, _ *DeploymentFetch, r *DeploymentRelease, _ time.Time) {
			r.Repository = "example/other"
		}},
		{"release-future", func(_ *DeploymentIdentity, _ *DeploymentSnapshot, _ *DeploymentFetch, r *DeploymentRelease, now time.Time) {
			r.PublishedAt = now.Add(time.Second)
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			id, now, snapshot, fetch := deploymentFixture()
			release := &DeploymentRelease{Repository: id.Repository, Tag: "v1", PublishedAt: now.Add(-time.Hour), ObservedAt: now.Add(-time.Minute), EvidenceID: "release-1"}
			tt.alter(&id, snapshot, fetch, release, now)
			got, err := ProjectDeployment(id, true, snapshot, fetch, release, now, time.Hour)
			if err == nil || got.LastSuccessful != nil {
				t.Fatalf("invalid fixture accepted: %+v, err=%v", got, err)
			}
		})
	}
}

func TestDeploymentProjectionRejectsIncompleteFetchRecords(t *testing.T) {
	id, now, snapshot, fetch := deploymentFixture()
	for _, tc := range []struct {
		name       string
		configured bool
		snapshot   *DeploymentSnapshot
		fetch      *DeploymentFetch
	}{
		{"success without snapshot", true, nil, fetch},
		{"snapshot without fetch", true, snapshot, nil},
		{"unconfigured with history", false, snapshot, fetch},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got, err := ProjectDeployment(id, tc.configured, tc.snapshot, tc.fetch, nil, now, time.Hour); err == nil || got.LastSuccessful != nil {
				t.Fatalf("invalid fixture accepted: %+v, err=%v", got, err)
			}
		})
	}
}

func TestDeploymentProjectionSupportsRollbackWithoutReleaseInference(t *testing.T) {
	id, now, snapshot, fetch := deploymentFixture()
	release := &DeploymentRelease{Repository: id.Repository, Tag: "v2", SHA: strings.Repeat("b", 40), PublishedAt: now.Add(-time.Hour), ObservedAt: now.Add(-time.Minute), EvidenceID: "release-2"}
	snapshot.DeploymentID = "rollback-2"
	got, err := ProjectDeployment(id, true, snapshot, fetch, release, now, time.Hour)
	if err != nil || got.State != DeploymentStateValid || got.LastSuccessful.Versions[0].VersionID != "v1" || got.LastSuccessful.Versions[0].CommitEvidence != nil || got.LatestRelease.Tag != "v2" || got.LastSuccessful.DeploymentID != "rollback-2" || !got.LastSuccessful.DeployedAt.After(release.PublishedAt) || !got.LastSuccessful.ObservedAt.Equal(snapshot.ObservedAt) {
		t.Fatalf("rollback/current observation replaced by release: %+v, err=%v", got, err)
	}
}

func TestDeploymentProjectionComparisonCountsOnlyTrafficAndKnownSHA(t *testing.T) {
	tests := []struct {
		name                  string
		traffic               []int
		commits               []string
		want                  DeploymentReleaseMatch
		match, other, unknown int
	}{
		{"all", []int{10000, 0}, []string{"a", ""}, DeploymentReleaseMatchAll, 10000, 0, 0},
		{"mixed", []int{9000, 1000}, []string{"a", "b"}, DeploymentReleaseMatchSome, 9000, 1000, 0},
		{"none", []int{9000, 1000}, []string{"b", "c"}, DeploymentReleaseMatchNone, 0, 10000, 0},
		{"zero-does-not-match", []int{0, 10000}, []string{"a", "b"}, DeploymentReleaseMatchNone, 0, 10000, 0},
		{"unknown-prevents-all", []int{9000, 1000}, []string{"a", ""}, DeploymentReleaseMatchUnknown, 9000, 0, 1000},
		{"unknown-prevents-none", []int{9000, 1000}, []string{"b", ""}, DeploymentReleaseMatchUnknown, 0, 9000, 1000},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			id, now, snapshot, fetch := deploymentFixture()
			snapshot.Versions = nil
			for i, points := range tt.traffic {
				version := DeployedVersion{VersionID: "version-" + string(rune('a'+i)), TrafficBasisPoints: deploymentPoints(points)}
				if tt.commits[i] != "" {
					version.CommitEvidence = &DeploymentCommitEvidence{Identity: id, VersionID: version.VersionID, SHA: strings.Repeat(tt.commits[i], 40), EvidenceID: "build-" + version.VersionID, ObservedAt: snapshot.ObservedAt}
				}
				snapshot.Versions = append(snapshot.Versions, version)
			}
			release := &DeploymentRelease{Repository: id.Repository, Tag: "release", SHA: strings.Repeat("a", 40), PublishedAt: now.Add(-time.Hour), ObservedAt: now.Add(-time.Minute), EvidenceID: "release-1"}
			got, err := ProjectDeployment(id, true, snapshot, fetch, release, now, time.Hour)
			if err != nil {
				t.Fatal(err)
			}
			if c := got.LastSuccessReleaseComparison; c == nil || c.State != tt.want || c.MatchingBasisPoints != tt.match || c.OtherBasisPoints != tt.other || c.UnknownBasisPoints != tt.unknown {
				t.Fatalf("comparison=%+v, want %+v", c, tt)
			}
		})
	}
}

func TestDeploymentProjectionComparisonUnavailableWithoutReleaseSHA(t *testing.T) {
	id, now, snapshot, fetch := deploymentFixture()
	release := &DeploymentRelease{Repository: id.Repository, Tag: "v2", PublishedAt: now.Add(-time.Hour), ObservedAt: now.Add(-time.Minute), EvidenceID: "release-2"}
	got, err := ProjectDeployment(id, true, snapshot, fetch, release, now, time.Hour)
	if err != nil || got.LatestRelease == nil || got.LastSuccessReleaseComparison != nil {
		t.Fatalf("unresolved release must remain separate: %+v, err=%v", got, err)
	}
}

func TestDeploymentTrafficBasisPointsRejectNonIntegralJSON(t *testing.T) {
	for _, value := range []string{"NaN", "Infinity", "1.5", "1e999", "null"} {
		t.Run(value, func(t *testing.T) {
			var v DeployedVersion
			err := json.Unmarshal([]byte(`{"version_id":"v2","traffic_basis_points":`+value+`}`), &v)
			if err != nil {
				return
			}
			id, now, snapshot, fetch := deploymentFixture()
			snapshot.Versions = append(snapshot.Versions, v)
			got, err := ProjectDeployment(id, true, snapshot, fetch, nil, now, time.Hour)
			if err == nil || got.LastSuccessful != nil {
				t.Fatalf("malformed allocation accepted: %+v", got)
			}
		})
	}
}

func TestDeploymentProjectionUnconfiguredDoesNotInventTarget(t *testing.T) {
	id, now, _, _ := deploymentFixture()
	id.Target = ""
	id.Provider = ""
	id.Account = ""
	got, err := ProjectDeployment(id, false, nil, nil, nil, now, time.Hour)
	if err != nil || got.State != DeploymentStateUnconfigured || got.LastSuccessful != nil {
		t.Fatalf("unconfigured target: %+v, err=%v", got, err)
	}
}

func TestDeploymentProjectionRejectsInappropriateFailureKind(t *testing.T) {
	id, now, snapshot, fetch := deploymentFixture()
	fetch.FailureKind = DeploymentFailureTimeout
	if got, err := ProjectDeployment(id, true, snapshot, fetch, nil, now, time.Hour); err == nil || got.LastSuccessful != nil {
		t.Fatalf("success with failure cause accepted: %+v", got)
	}
	fetch.Result = DeploymentFetchFailed
	fetch.FinishedAt = now
	got, err := ProjectDeployment(id, true, snapshot, fetch, nil, now, time.Hour)
	if err != nil || got.State != DeploymentStateFailed || got.LatestFetch.FailureKind != DeploymentFailureTimeout {
		t.Fatalf("failed fetch cause missing: %+v, err=%v", got, err)
	}
	fetch.FailureKind = "arbitrary response"
	if got, err := ProjectDeployment(id, true, snapshot, fetch, nil, now, time.Hour); err == nil || got.LastSuccessful != nil {
		t.Fatalf("unrecognized cause accepted: %+v", got)
	}
}

func TestDeploymentProjectionRejectsInvalidDeploymentMetadata(t *testing.T) {
	for _, tt := range []struct {
		name  string
		alter func(*DeploymentSnapshot)
	}{
		{"missing-id", func(s *DeploymentSnapshot) { s.DeploymentID = "" }},
		{"invalid-id", func(s *DeploymentSnapshot) { s.DeploymentID = "https://example.invalid/record" }},
		{"missing-deployed-time", func(s *DeploymentSnapshot) { s.DeployedAt = time.Time{} }},
		{"deployment-after-observation", func(s *DeploymentSnapshot) { s.DeployedAt = s.ObservedAt.Add(time.Nanosecond) }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			id, now, snapshot, fetch := deploymentFixture()
			tt.alter(snapshot)
			got, err := ProjectDeployment(id, true, snapshot, fetch, nil, now, time.Hour)
			if err == nil || got.LastSuccessful != nil {
				t.Fatalf("invalid deployment identity/time accepted: %+v", got)
			}
		})
	}
}
