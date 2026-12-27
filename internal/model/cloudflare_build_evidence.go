package model

import (
	"errors"
	"fmt"
	"time"
)

// CloudflareBuildLookupState describes only collection of build metadata.
type CloudflareBuildLookupState string

const (
	CloudflareBuildLookupNotChecked CloudflareBuildLookupState = "not_checked"
	CloudflareBuildLookupFailed     CloudflareBuildLookupState = "failed"
	CloudflareBuildLookupSuccess    CloudflareBuildLookupState = "success"
)

// CloudflareBuildOutcome describes a normalized build outcome, never traffic
// or a deployment status. Unknown provider outcomes must remain unknown.
type CloudflareBuildOutcome string

const (
	CloudflareBuildOutcomeUnknown    CloudflareBuildOutcome = "unknown"
	CloudflareBuildOutcomeSuccess    CloudflareBuildOutcome = "success"
	CloudflareBuildOutcomeNonSuccess CloudflareBuildOutcome = "non_success"
)

// CloudflareVersionBuild is a minimal already-bound record from version-keyed
// build metadata. The future collector must verify repository and destination
// binding; raw build responses (including environment variables) do not belong
// at this boundary.
type CloudflareVersionBuild struct {
	Identity   DeploymentIdentity
	VersionID  string
	BuildID    string
	SHA        string
	Outcome    CloudflareBuildOutcome
	ObservedAt time.Time
}

// CloudflareBuildLookup is the result of a lookup keyed by exact version ID.
// A successful empty response differs from an unattempted or failed lookup.
type CloudflareBuildLookup struct {
	State   CloudflareBuildLookupState
	Records map[string]CloudflareVersionBuild
}

// CloudflareVersionBuildLink shows the independent provenance and outcome of
// accepted build evidence. Rejected or missing records carry no build ID.
type CloudflareVersionBuildLink struct {
	State   DeploymentEnrichmentState `json:"state"`
	BuildID string                    `json:"build_id,omitempty"`
	Outcome CloudflareBuildOutcome    `json:"outcome"`
}

// CloudflareDeploymentComposition combines the provider's deployment projection
// with independent build lookup and association states. Previous build lookup
// results are not retained here; a future observation store must keep the last
// successful build lookup separately from the latest attempt.
type CloudflareDeploymentComposition struct {
	Deployment  DeploymentComposition                 `json:"deployment"`
	LookupState CloudflareBuildLookupState            `json:"lookup_state"`
	BuildLinks  map[string]CloudflareVersionBuildLink `json:"build_links,omitempty"`
}

// ComposeCloudflareDeployment associates only explicitly observed deployment
// versions with exact version-keyed build records. Cloudflare documents this
// order at https://developers.cloudflare.com/workers/ci-cd/builds/api-reference/.
// The latest successful build is not necessarily deployed. The function only
// normalizes supplied metadata; it performs no API calls or state mutations.
func ComposeCloudflareDeployment(id DeploymentIdentity, configured bool, snapshot *DeploymentSnapshot, fetch *DeploymentFetch, release *DeploymentRelease, resolution *DeploymentTagResolution, lookup *CloudflareBuildLookup, now time.Time, maxAge time.Duration) (CloudflareDeploymentComposition, error) {
	out := CloudflareDeploymentComposition{LookupState: CloudflareBuildLookupNotChecked}
	if id.Provider != "cloudflare" {
		return CloudflareDeploymentComposition{}, errors.New("compose Cloudflare deployment: invalid provider")
	}
	if lookup != nil {
		if lookup.State != CloudflareBuildLookupNotChecked && (!configured || snapshot == nil) {
			return CloudflareDeploymentComposition{}, errors.New("compose Cloudflare deployment: attempted build lookup without bound deployment")
		}
		switch lookup.State {
		case CloudflareBuildLookupNotChecked, CloudflareBuildLookupFailed:
			if len(lookup.Records) > 0 {
				return CloudflareDeploymentComposition{}, errors.New("compose Cloudflare deployment: unsuccessful lookup contains records")
			}
		case CloudflareBuildLookupSuccess:
		default:
			return CloudflareDeploymentComposition{}, errors.New("compose Cloudflare deployment: invalid lookup state")
		}
		out.LookupState = lookup.State
	}
	commitRejections := make(map[string]bool)
	if snapshot != nil {
		copied := *snapshot
		copied.Versions = append([]DeployedVersion(nil), snapshot.Versions...)
		out.BuildLinks = make(map[string]CloudflareVersionBuildLink, len(copied.Versions))
		for i := range copied.Versions {
			v := &copied.Versions[i]
			if v.CommitEvidence != nil {
				return CloudflareDeploymentComposition{}, errors.New("compose Cloudflare deployment: expected unenriched snapshot")
			}
			link := CloudflareVersionBuildLink{State: DeploymentEnrichmentMissing, Outcome: CloudflareBuildOutcomeUnknown}
			if lookup != nil && lookup.State == CloudflareBuildLookupSuccess {
				if row, ok := lookup.Records[v.VersionID]; ok {
					link.State = DeploymentEnrichmentRejected
					ev := &DeploymentCommitEvidence{Identity: row.Identity, VersionID: row.VersionID, SHA: row.SHA, EvidenceID: row.BuildID, ObservedAt: row.ObservedAt}
					if row.Identity == id && row.VersionID == v.VersionID && deploymentRecordID.MatchString(row.BuildID) && observedDeploymentTime(row.ObservedAt, now) {
						if row.SHA != "" {
							if validDeploymentCommitEvidence(id, v.VersionID, ev, now) {
								v.CommitEvidence = ev
							} else {
								commitRejections[v.VersionID] = true
							}
						}
						link.State = DeploymentEnrichmentVerified
						link.BuildID = row.BuildID
						switch row.Outcome {
						case CloudflareBuildOutcomeSuccess, CloudflareBuildOutcomeNonSuccess:
							link.Outcome = row.Outcome
						}
					}
				}
			}
			out.BuildLinks[v.VersionID] = link
		}
		snapshot = &copied
	}
	composed, err := ComposeDeploymentObservation(id, configured, snapshot, fetch, release, resolution, now, maxAge)
	if err != nil {
		return CloudflareDeploymentComposition{}, fmt.Errorf("compose Cloudflare deployment: %w", err)
	}
	for version, link := range out.BuildLinks {
		if link.State == DeploymentEnrichmentRejected || commitRejections[version] {
			composed.VersionCommitStates[version] = DeploymentEnrichmentRejected
		}
	}
	out.Deployment = composed
	return out, nil
}
