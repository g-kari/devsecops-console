package model

import (
	"fmt"
	"time"
)

// DeploymentEnrichmentState distinguishes optional commit evidence that was
// absent, rejected, or accepted by the binding and metadata checks. It does
// not assert that a provider build succeeded or a version serves traffic.
type DeploymentEnrichmentState string

const (
	DeploymentEnrichmentMissing  DeploymentEnrichmentState = "missing"
	DeploymentEnrichmentRejected DeploymentEnrichmentState = "rejected"
	DeploymentEnrichmentVerified DeploymentEnrichmentState = "verified"
)

// DeploymentTagResolution is separate evidence for the exact release tag.
// A future collector must derive it from the resolved tag, never the branch
// configured as the release's target, or the latest commit of a repository.
type DeploymentTagResolution struct {
	Repository string    `json:"repository"`
	Tag        string    `json:"tag"`
	SHA        string    `json:"sha"`
	EvidenceID string    `json:"evidence_id"`
	ObservedAt time.Time `json:"observed_at"`
}

// DeploymentComposition retains the strict deployment projection and separately
// reports the status of optional metadata enrichment. Rejected candidate
// values are not returned. A release commit requires separate tag evidence.
type DeploymentComposition struct {
	Projection          DeploymentProjection                 `json:"projection"`
	VersionCommitStates map[string]DeploymentEnrichmentState `json:"version_commit_states,omitempty"`
	ReleaseCommitState  DeploymentEnrichmentState            `json:"release_commit_state"`
	ReleaseTagEvidence  *DeploymentTagResolution             `json:"release_tag_evidence,omitempty"`
}

// ComposeDeploymentObservation is the read-only normalization boundary for
// already collected, explicitly bound metadata. A malformed optional SHA
// cannot erase an otherwise valid deployment allocation. Malformed core
// observations still fail the strict projection and are never repaired here.
// This function performs no collection, persistence, or finding transitions.
func ComposeDeploymentObservation(id DeploymentIdentity, configured bool, snapshot *DeploymentSnapshot, fetch *DeploymentFetch, release *DeploymentRelease, resolution *DeploymentTagResolution, now time.Time, maxAge time.Duration) (DeploymentComposition, error) {
	result := DeploymentComposition{ReleaseCommitState: DeploymentEnrichmentMissing}
	if snapshot != nil {
		copied := *snapshot
		copied.Versions = append([]DeployedVersion(nil), snapshot.Versions...)
		result.VersionCommitStates = make(map[string]DeploymentEnrichmentState, len(copied.Versions))
		for i := range copied.Versions {
			v := &copied.Versions[i]
			switch {
			case v.CommitEvidence == nil:
				result.VersionCommitStates[v.VersionID] = DeploymentEnrichmentMissing
			case validDeploymentCommitEvidence(id, v.VersionID, v.CommitEvidence, now):
				result.VersionCommitStates[v.VersionID] = DeploymentEnrichmentVerified
			default:
				result.VersionCommitStates[v.VersionID] = DeploymentEnrichmentRejected
				v.CommitEvidence = nil
			}
		}
		snapshot = &copied
	}
	if release != nil {
		copied := *release
		// Release metadata alone is not exact tag resolution evidence.
		copied.SHA = ""
		if resolution != nil {
			result.ReleaseCommitState = DeploymentEnrichmentRejected
			if resolution.Repository == id.Repository && resolution.Repository == copied.Repository && resolution.Tag == copied.Tag && validDeploymentSHA(resolution.SHA) && deploymentRecordID.MatchString(resolution.EvidenceID) && observedDeploymentTime(resolution.ObservedAt, now) && !resolution.ObservedAt.Before(copied.PublishedAt) {
				copied.SHA = resolution.SHA
				result.ReleaseCommitState = DeploymentEnrichmentVerified
				evidence := *resolution
				result.ReleaseTagEvidence = &evidence
			}
		}
		release = &copied
	} else if resolution != nil {
		result.ReleaseCommitState = DeploymentEnrichmentRejected
	}
	projection, err := ProjectDeployment(id, configured, snapshot, fetch, release, now, maxAge)
	if err != nil {
		return DeploymentComposition{}, fmt.Errorf("compose deployment observation: %w", err)
	}
	result.Projection = projection
	return result, nil
}
