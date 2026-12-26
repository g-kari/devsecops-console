package model

import (
	"errors"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// DeploymentBranchResult separates evidence availability from equality. A
// different SHA is not proof of an older build, unsafe code or live traffic.
type DeploymentBranchResult string

const (
	DeploymentBranchUnknown   DeploymentBranchResult = "unknown"
	DeploymentBranchRejected  DeploymentBranchResult = "rejected"
	DeploymentBranchStale     DeploymentBranchResult = "stale"
	DeploymentBranchVerified  DeploymentBranchResult = "verified"
	DeploymentBranchMatch     DeploymentBranchResult = "match"
	DeploymentBranchDifferent DeploymentBranchResult = "different"
)

// DeploymentBranchExpectation is an explicit expected short branch name for
// the configured destination. It must not be inferred from a default branch.
type DeploymentBranchExpectation struct {
	Identity DeploymentIdentity
	Branch   string
}

// DeploymentBuildBranchEvidence is already-bound version-keyed build metadata.
// Branch and SHA are independently optional. This model makes no provider call.
type DeploymentBuildBranchEvidence struct {
	Build  CloudflareVersionBuild
	Branch string
}

// DeploymentBranchHeadEvidence is an independent observation of a repository
// branch. EvidenceID refers to an existing observation, never an endpoint.
type DeploymentBranchHeadEvidence struct {
	Repository string
	Branch     string
	SHA        string
	EvidenceID string
	ObservedAt time.Time
}

// DeploymentBranchComparisonInput uses the same explicit destination binding
// as deployment observations and supplies independent normalized references.
type DeploymentBranchComparisonInput struct {
	Identity       DeploymentIdentity
	Configured     bool
	Snapshot       *DeploymentSnapshot
	Fetch          *DeploymentFetch
	Expected       *DeploymentBranchExpectation
	LookupState    CloudflareBuildLookupState
	Builds         map[string]DeploymentBuildBranchEvidence
	ConfiguredHead *DeploymentBranchHeadEvidence
	DefaultHead    *DeploymentBranchHeadEvidence
}

// DeploymentVersionBranchComparison reports equality, not ancestry, runtime
// requests or remediation. Allocation is an observed configured basis point
// value; zero is explicit and not evidence of traffic.
type DeploymentVersionBranchComparison struct {
	Allocation          int
	BuildState          DeploymentBranchResult
	BuildOutcome        CloudflareBuildOutcome
	BuildID             string
	BuildObservedAt     time.Time
	ObservedBranchState DeploymentBranchResult
	ObservedBranch      string
	BuildSHAState       DeploymentBranchResult
	BuildSHA            string
	BranchMatch         DeploymentBranchResult
	HeadMatch           DeploymentBranchResult
}

// DeploymentBranchProjection keeps the source observation state, collection
// outcome and repository references separate. Only a current valid snapshot
// contributes version comparisons. Historical allocations are retained without
// implying a current match.
type DeploymentBranchProjection struct {
	DeploymentState     DeploymentState
	LookupState         CloudflareBuildLookupState
	ExpectedBranchState DeploymentBranchResult
	ExpectedBranch      string
	ConfiguredHeadState DeploymentBranchResult
	ConfiguredHead      *DeploymentBranchHeadEvidence
	DefaultHeadState    DeploymentBranchResult
	DefaultHead         *DeploymentBranchHeadEvidence
	Versions            map[string]DeploymentVersionBranchComparison
}

func validDeploymentBranchName(branch string) bool {
	if branch == "" || len(branch) > 256 || !utf8.ValidString(branch) || strings.TrimSpace(branch) != branch ||
		branch == "HEAD" || branch == "@" || strings.HasPrefix(branch, "-") ||
		strings.HasPrefix(branch, "refs/") || strings.Contains(branch, "..") ||
		strings.Contains(branch, "@{") || strings.ContainsAny(branch, " ~^:?*[\\") ||
		strings.HasSuffix(branch, ".") || strings.IndexFunc(branch, unicode.IsControl) >= 0 {
		return false
	}
	for _, part := range strings.Split(branch, "/") {
		if part == "" || strings.HasPrefix(part, ".") || strings.HasSuffix(part, ".lock") {
			return false
		}
	}
	return true
}

func deploymentBranchHead(id DeploymentIdentity, branch string, evidence *DeploymentBranchHeadEvidence, now time.Time, maxAge time.Duration) (DeploymentBranchResult, *DeploymentBranchHeadEvidence) {
	if evidence == nil {
		return DeploymentBranchUnknown, nil
	}
	if evidence.Repository != id.Repository || evidence.Branch != branch ||
		!validDeploymentBranchName(branch) || !validDeploymentSHA(evidence.SHA) ||
		!deploymentRecordID.MatchString(evidence.EvidenceID) || !observedDeploymentTime(evidence.ObservedAt, now) {
		return DeploymentBranchRejected, nil
	}
	if now.Sub(evidence.ObservedAt) > maxAge {
		return DeploymentBranchStale, nil
	}
	copy := *evidence
	return DeploymentBranchVerified, &copy
}

func compareDeploymentBranchValue(a, b string) DeploymentBranchResult {
	switch {
	case a == "" || b == "":
		return DeploymentBranchUnknown
	case a == b:
		return DeploymentBranchMatch
	default:
		return DeploymentBranchDifferent
	}
}

func deploymentBuildBranchRecord(id DeploymentIdentity, version DeployedVersion, row DeploymentBuildBranchEvidence, now time.Time, maxAge time.Duration, v DeploymentVersionBranchComparison) DeploymentVersionBranchComparison {
	build := row.Build
	if build.Identity != id || build.VersionID != version.VersionID ||
		!deploymentRecordID.MatchString(build.BuildID) || !observedDeploymentTime(build.ObservedAt, now) {
		v.BuildState = DeploymentBranchRejected
		return v
	}
	if now.Sub(build.ObservedAt) > maxAge {
		v.BuildState = DeploymentBranchStale
		return v
	}
	if build.Outcome != CloudflareBuildOutcomeSuccess {
		if build.Outcome == CloudflareBuildOutcomeNonSuccess {
			v.BuildOutcome = build.Outcome
		}
		return v
	}
	// A retained commit observation is already validated by ProjectDeployment.
	// Contradictory exact version evidence cannot establish a current match.
	// Missing SHA in the new build record never borrows the retained SHA.
	if evidence := version.CommitEvidence; evidence != nil && validDeploymentSHA(build.SHA) && evidence.SHA != build.SHA {
		v.BuildState = DeploymentBranchRejected
		return v
	}
	v.BuildOutcome = build.Outcome
	v.BuildState = DeploymentBranchVerified
	v.BuildID = build.BuildID
	v.BuildObservedAt = build.ObservedAt
	switch {
	case validDeploymentBranchName(row.Branch):
		v.ObservedBranchState = DeploymentBranchVerified
		v.ObservedBranch = row.Branch
	case row.Branch != "":
		v.ObservedBranchState = DeploymentBranchRejected
	}
	switch {
	case validDeploymentSHA(build.SHA):
		v.BuildSHAState = DeploymentBranchVerified
		v.BuildSHA = build.SHA
	case build.SHA != "":
		v.BuildSHAState = DeploymentBranchRejected
	}
	return v
}

// ProjectDeploymentBranchComparison compares current observed build branches
// and SHAs with explicitly bound expectations. The default branch is an
// independent reference only. It performs no I/O and changes no configuration.
// Callers must independently validate the source and configuration revision.
func ProjectDeploymentBranchComparison(in DeploymentBranchComparisonInput, now time.Time, maxAge time.Duration) (DeploymentBranchProjection, error) {
	if in.Identity.Provider != "cloudflare" {
		return DeploymentBranchProjection{}, errors.New("deployment branch comparison: invalid provider")
	}
	projected, err := ProjectDeployment(in.Identity, in.Configured, in.Snapshot, in.Fetch, nil, now, maxAge)
	if err != nil {
		return DeploymentBranchProjection{}, err
	}
	switch in.LookupState {
	case CloudflareBuildLookupNotChecked, CloudflareBuildLookupFailed:
		if len(in.Builds) != 0 {
			return DeploymentBranchProjection{}, errors.New("deployment branch comparison: unsuccessful lookup contains records")
		}
	case CloudflareBuildLookupSuccess:
	default:
		return DeploymentBranchProjection{}, errors.New("deployment branch comparison: invalid lookup state")
	}
	if in.LookupState != CloudflareBuildLookupNotChecked && (!in.Configured || projected.LastSuccessful == nil) {
		return DeploymentBranchProjection{}, errors.New("deployment branch comparison: no bound deployment for lookup")
	}
	out := DeploymentBranchProjection{
		DeploymentState:     projected.State,
		LookupState:         in.LookupState,
		ExpectedBranchState: DeploymentBranchUnknown,
		ConfiguredHeadState: DeploymentBranchUnknown,
		DefaultHeadState:    DeploymentBranchUnknown,
	}
	if in.Configured && in.Expected != nil {
		if in.Expected.Identity == in.Identity && validDeploymentBranchName(in.Expected.Branch) {
			out.ExpectedBranchState = DeploymentBranchVerified
			out.ExpectedBranch = in.Expected.Branch
		} else {
			out.ExpectedBranchState = DeploymentBranchRejected
		}
	}
	if out.ExpectedBranch != "" {
		out.ConfiguredHeadState, out.ConfiguredHead = deploymentBranchHead(in.Identity, out.ExpectedBranch, in.ConfiguredHead, now, maxAge)
	}
	if in.DefaultHead != nil {
		out.DefaultHeadState, out.DefaultHead = deploymentBranchHead(in.Identity, in.DefaultHead.Branch, in.DefaultHead, now, maxAge)
	}
	if projected.LastSuccessful == nil {
		return out, nil
	}
	out.Versions = make(map[string]DeploymentVersionBranchComparison, len(projected.LastSuccessful.Versions))
	for _, version := range projected.LastSuccessful.Versions {
		result := DeploymentVersionBranchComparison{
			Allocation:          *version.TrafficBasisPoints,
			BuildState:          DeploymentBranchUnknown,
			BuildOutcome:        CloudflareBuildOutcomeUnknown,
			ObservedBranchState: DeploymentBranchUnknown,
			BuildSHAState:       DeploymentBranchUnknown,
			BranchMatch:         DeploymentBranchUnknown,
			HeadMatch:           DeploymentBranchUnknown,
		}
		if projected.State == DeploymentStateValid && in.LookupState == CloudflareBuildLookupSuccess {
			if row, ok := in.Builds[version.VersionID]; ok {
				result = deploymentBuildBranchRecord(in.Identity, version, row, now, maxAge, result)
				result.BranchMatch = compareDeploymentBranchValue(result.ObservedBranch, out.ExpectedBranch)
				if out.ConfiguredHead != nil {
					result.HeadMatch = compareDeploymentBranchValue(result.BuildSHA, out.ConfiguredHead.SHA)
				}
			}
		}
		out.Versions[version.VersionID] = result
	}
	return out, nil
}
