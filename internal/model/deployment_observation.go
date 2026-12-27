package model

import (
	"errors"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
)

// DeploymentIdentity is the explicitly configured binding for an existing asset.
// Exact equality prevents joining observations from other assets or destinations.
type DeploymentIdentity struct {
	AssetID     string `json:"asset_id"`
	Repository  string `json:"repository"`
	Environment string `json:"environment"`
	Provider    string `json:"provider"`
	Account     string `json:"account"`
	Target      string `json:"target"`
}

// DeploymentState describes the availability of deployment observations, not
// runtime health, actual requests served, or the state of a security finding.
type DeploymentState string

const (
	DeploymentStateUnconfigured DeploymentState = "unconfigured"
	DeploymentStateMissing      DeploymentState = "missing"
	DeploymentStateFailed       DeploymentState = "failed"
	DeploymentStateEmpty        DeploymentState = "empty"
	DeploymentStateStale        DeploymentState = "stale"
	DeploymentStateValid        DeploymentState = "valid"
)

// DeploymentFetchResult is the outcome of one completed metadata collection.
type DeploymentFetchResult string

const (
	DeploymentFetchSuccess DeploymentFetchResult = "success"
	DeploymentFetchFailed  DeploymentFetchResult = "failed"
	DeploymentFetchEmpty   DeploymentFetchResult = "empty"
)

// DeploymentFailureKind carries only a classified reason, never raw API errors.
type DeploymentFailureKind string

const (
	DeploymentFailurePermission  DeploymentFailureKind = "permission"
	DeploymentFailureRateLimited DeploymentFailureKind = "rate_limited"
	DeploymentFailureTimeout     DeploymentFailureKind = "timeout"
	DeploymentFailureOther       DeploymentFailureKind = "other"
)

// DeploymentFetch describes the most recent completed attempt, which can differ
// from the last successful observation. An empty failure kind means unknown.
type DeploymentFetch struct {
	Identity    DeploymentIdentity    `json:"identity"`
	FinishedAt  time.Time             `json:"finished_at"`
	Result      DeploymentFetchResult `json:"result"`
	FailureKind DeploymentFailureKind `json:"failure_kind,omitempty"`
}

// DeploymentCommitEvidence binds a specific observed version and destination to
// a Git SHA. EvidenceID is an opaque provenance reference, not an endpoint.
type DeploymentCommitEvidence struct {
	Identity   DeploymentIdentity `json:"identity"`
	VersionID  string             `json:"version_id"`
	SHA        string             `json:"sha"`
	EvidenceID string             `json:"evidence_id"`
	ObservedAt time.Time          `json:"observed_at"`
}

// DeployedVersion represents the configured traffic allocation, not measured
// traffic. One basis point is 0.01%; nil is missing and zero is explicit.
// A future adapter must reject precision it cannot represent, not round it.
type DeployedVersion struct {
	VersionID          string                    `json:"version_id"`
	TrafficBasisPoints *int                      `json:"traffic_basis_points"`
	CommitEvidence     *DeploymentCommitEvidence `json:"commit_evidence,omitempty"`
}

// DeploymentSnapshot is a complete successful observation of the selected
// destination. DeployedAt is the provider deployment time, independently of
// ObservedAt (collection completion) and the age of a deployed version.
type DeploymentSnapshot struct {
	Identity     DeploymentIdentity `json:"identity"`
	DeploymentID string             `json:"deployment_id"`
	DeployedAt   time.Time          `json:"deployed_at"`
	ObservedAt   time.Time          `json:"observed_at"`
	EvidenceID   string             `json:"evidence_id"`
	Versions     []DeployedVersion  `json:"versions"`
}

// DeploymentRelease is independent repository release metadata. A missing SHA
// means the release tag is unresolved; neither tag nor SHA proves deployment.
type DeploymentRelease struct {
	Repository  string    `json:"repository"`
	Tag         string    `json:"tag"`
	SHA         string    `json:"sha,omitempty"`
	EvidenceID  string    `json:"evidence_id"`
	PublishedAt time.Time `json:"published_at"`
	ObservedAt  time.Time `json:"observed_at"`
}

// DeploymentReleaseMatch describes SHA matching within the last successful
// traffic allocation. Unknown positive traffic prevents a definitive result.
type DeploymentReleaseMatch string

const (
	DeploymentReleaseMatchAll     DeploymentReleaseMatch = "all"
	DeploymentReleaseMatchSome    DeploymentReleaseMatch = "some"
	DeploymentReleaseMatchNone    DeploymentReleaseMatch = "none"
	DeploymentReleaseMatchUnknown DeploymentReleaseMatch = "unknown"
)

// DeploymentReleaseComparison quantifies the known matching, known different,
// and unknown allocations, excluding zero-traffic versions from the result.
type DeploymentReleaseComparison struct {
	State               DeploymentReleaseMatch `json:"state"`
	MatchingBasisPoints int                    `json:"matching_basis_points"`
	OtherBasisPoints    int                    `json:"other_basis_points"`
	UnknownBasisPoints  int                    `json:"unknown_basis_points"`
}

// DeploymentProjection keeps the latest attempt and last successful snapshot
// separate. A failed/stale observation must not be shown as current.
// LastSuccessReleaseComparison is nil without a successful snapshot and known
// release SHA, and refers only to the retained observation, not live traffic.
type DeploymentProjection struct {
	State                        DeploymentState              `json:"state"`
	LastSuccessful               *DeploymentSnapshot          `json:"last_successful,omitempty"`
	LatestFetch                  *DeploymentFetch             `json:"latest_fetch,omitempty"`
	LatestFetchStale             bool                         `json:"latest_fetch_stale"`
	LastSuccessStale             bool                         `json:"last_success_stale"`
	LatestRelease                *DeploymentRelease           `json:"latest_release,omitempty"`
	LastSuccessReleaseComparison *DeploymentReleaseComparison `json:"last_success_release_comparison,omitempty"`
}

var (
	deploymentRepository = regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`)
	deploymentRecordID   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)
	deploymentCommitSHA  = regexp.MustCompile(`^[0-9a-f]{40}$`)
)

func validDeploymentLabel(s string) bool {
	return s != "" && len(s) <= 256 && strings.TrimSpace(s) == s &&
		!strings.Contains(s, "://") && !strings.Contains(s, "@") &&
		strings.IndexFunc(s, unicode.IsControl) == -1
}

func validDeploymentIdentity(id DeploymentIdentity, configured bool) bool {
	if !validDeploymentLabel(id.AssetID) || !validDeploymentLabel(id.Environment) ||
		len(id.Repository) > 256 || !deploymentRepository.MatchString(id.Repository) {
		return false
	}
	for _, value := range []string{id.Provider, id.Account, id.Target} {
		if !configured && value == "" {
			continue
		}
		if !validDeploymentLabel(value) {
			return false
		}
	}
	return true
}

func validDeploymentSHA(s string) bool {
	return deploymentCommitSHA.MatchString(s) && s != strings.Repeat("0", 40)
}

func observedDeploymentTime(at, now time.Time) bool {
	return !at.IsZero() && !at.After(now)
}

// ProjectDeployment is a deterministic, read-only projection of already-bound
// normalized records. It does not fetch, persist, resolve findings or change
// configuration. Invalid or ambiguous records return no usable projection.
func ProjectDeployment(id DeploymentIdentity, configured bool, snapshot *DeploymentSnapshot, fetch *DeploymentFetch, release *DeploymentRelease, now time.Time, maxAge time.Duration) (DeploymentProjection, error) {
	if now.IsZero() || maxAge <= 0 || !validDeploymentIdentity(id, configured) {
		return DeploymentProjection{}, errors.New("deployment projection: invalid binding or freshness window")
	}
	p := DeploymentProjection{State: DeploymentStateMissing}
	if release != nil {
		if release.Repository != id.Repository || !validDeploymentLabel(release.Tag) ||
			!deploymentRecordID.MatchString(release.EvidenceID) || !observedDeploymentTime(release.ObservedAt, now) ||
			!observedDeploymentTime(release.PublishedAt, release.ObservedAt) ||
			(release.SHA != "" && !validDeploymentSHA(release.SHA)) {
			return DeploymentProjection{}, errors.New("deployment projection: invalid release evidence")
		}
		copy := *release
		p.LatestRelease = &copy
	}
	if !configured {
		if snapshot != nil || fetch != nil {
			return DeploymentProjection{}, errors.New("deployment projection: unconfigured binding has deployment observations")
		}
		p.State = DeploymentStateUnconfigured
		return p, nil
	}
	if fetch == nil {
		if snapshot != nil {
			return DeploymentProjection{}, errors.New("deployment projection: observation has no fetch outcome")
		}
		return p, nil
	}
	if fetch.Identity != id || !observedDeploymentTime(fetch.FinishedAt, now) {
		return DeploymentProjection{}, errors.New("deployment projection: invalid fetch binding or time")
	}
	switch fetch.Result {
	case DeploymentFetchSuccess:
		if fetch.FailureKind != "" || snapshot == nil || !fetch.FinishedAt.Equal(snapshot.ObservedAt) {
			return DeploymentProjection{}, errors.New("deployment projection: success lacks matching observation")
		}
		p.State = DeploymentStateValid
	case DeploymentFetchEmpty:
		if fetch.FailureKind != "" || (snapshot != nil && !fetch.FinishedAt.After(snapshot.ObservedAt)) {
			return DeploymentProjection{}, errors.New("deployment projection: invalid empty observation")
		}
		p.State = DeploymentStateEmpty
	case DeploymentFetchFailed:
		switch fetch.FailureKind {
		case "", DeploymentFailurePermission, DeploymentFailureRateLimited, DeploymentFailureTimeout, DeploymentFailureOther:
		default:
			return DeploymentProjection{}, errors.New("deployment projection: invalid failure classification")
		}
		if snapshot != nil && !fetch.FinishedAt.After(snapshot.ObservedAt) {
			return DeploymentProjection{}, errors.New("deployment projection: conflicting observation and fetch times")
		}
		p.State = DeploymentStateFailed
	default:
		return DeploymentProjection{}, errors.New("deployment projection: invalid fetch outcome")
	}
	copyFetch := *fetch
	p.LatestFetch = &copyFetch
	p.LatestFetchStale = now.Sub(fetch.FinishedAt) > maxAge
	if snapshot == nil {
		return p, nil
	}
	clean, err := validatedDeploymentSnapshot(id, snapshot, now)
	if err != nil {
		return DeploymentProjection{}, err
	}
	p.LastSuccessful = clean
	p.LastSuccessStale = now.Sub(clean.ObservedAt) > maxAge
	if p.State == DeploymentStateValid && p.LastSuccessStale {
		p.State = DeploymentStateStale
	}
	if release != nil && release.SHA != "" {
		p.LastSuccessReleaseComparison = compareDeploymentRelease(clean.Versions, release.SHA)
	}
	return p, nil
}

func validatedDeploymentSnapshot(id DeploymentIdentity, snapshot *DeploymentSnapshot, now time.Time) (*DeploymentSnapshot, error) {
	if snapshot.Identity != id || !observedDeploymentTime(snapshot.ObservedAt, now) ||
		!deploymentRecordID.MatchString(snapshot.DeploymentID) || !observedDeploymentTime(snapshot.DeployedAt, snapshot.ObservedAt) ||
		!deploymentRecordID.MatchString(snapshot.EvidenceID) || len(snapshot.Versions) == 0 {
		return nil, errors.New("deployment projection: invalid snapshot binding or metadata")
	}
	seen := make(map[string]bool, len(snapshot.Versions))
	copy := *snapshot
	copy.Versions = make([]DeployedVersion, 0, len(snapshot.Versions))
	total := 0
	for _, version := range snapshot.Versions {
		if !deploymentRecordID.MatchString(version.VersionID) || seen[version.VersionID] || version.TrafficBasisPoints == nil {
			return nil, errors.New("deployment projection: duplicate or incomplete version")
		}
		points := *version.TrafficBasisPoints
		if points < 0 || points > 10000 || total > 10000-points {
			return nil, errors.New("deployment projection: invalid traffic allocation")
		}
		total += points
		seen[version.VersionID] = true
		version.TrafficBasisPoints = &points
		if evidence := version.CommitEvidence; evidence != nil {
			if !validDeploymentCommitEvidence(id, version.VersionID, evidence, now) {
				return nil, errors.New("deployment projection: invalid version commit evidence")
			}
			copyEvidence := *evidence
			version.CommitEvidence = &copyEvidence
		}
		copy.Versions = append(copy.Versions, version)
	}
	if total != 10000 {
		return nil, errors.New("deployment projection: incomplete traffic allocation")
	}
	slices.SortFunc(copy.Versions, func(a, b DeployedVersion) int {
		return strings.Compare(a.VersionID, b.VersionID)
	})
	return &copy, nil
}

func validDeploymentCommitEvidence(id DeploymentIdentity, versionID string, evidence *DeploymentCommitEvidence, now time.Time) bool {
	return evidence != nil && evidence.Identity == id && evidence.VersionID == versionID && validDeploymentSHA(evidence.SHA) &&
		deploymentRecordID.MatchString(evidence.EvidenceID) && observedDeploymentTime(evidence.ObservedAt, now)
}

func compareDeploymentRelease(versions []DeployedVersion, sha string) *DeploymentReleaseComparison {
	c := &DeploymentReleaseComparison{}
	for _, version := range versions {
		points := *version.TrafficBasisPoints
		switch {
		case version.CommitEvidence == nil:
			c.UnknownBasisPoints += points
		case version.CommitEvidence.SHA == sha:
			c.MatchingBasisPoints += points
		default:
			c.OtherBasisPoints += points
		}
	}
	switch {
	case c.UnknownBasisPoints != 0:
		c.State = DeploymentReleaseMatchUnknown
	case c.MatchingBasisPoints == 10000:
		c.State = DeploymentReleaseMatchAll
	case c.MatchingBasisPoints == 0:
		c.State = DeploymentReleaseMatchNone
	default:
		c.State = DeploymentReleaseMatchSome
	}
	return c
}
