package adapter

import (
	"encoding/json/jsontext"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/model"
)

const (
	cloudflareDeploymentMaxBytes = 4 * 1024 * 1024
	cloudflareVersionQueryLimit  = 20
)

var (
	cloudflareUUID       = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	cloudflareWorkerTag  = regexp.MustCompile(`^[0-9a-f]{32}$`)
	cloudflareSHA        = regexp.MustCompile(`^[0-9a-f]{40}$`)
	cloudflarePercentage = regexp.MustCompile(`^(0|[1-9][0-9]{0,2})(\.[0-9]+)?$`)
)

type cfDeploymentPageInfo struct {
	Page       *int `json:"page"`
	TotalPages *int `json:"total_pages"`
	Count      *int `json:"count"`
	TotalCount *int `json:"total_count"`
}
type cfDeploymentEnvelope struct {
	Success    bool                 `json:"success"`
	Errors     []jsontext.Value     `json:"errors"`
	Result     jsontext.Value       `json:"result"`
	ResultInfo cfDeploymentPageInfo `json:"result_info"`
}

// Pagination metadata is optional. If supplied, it must not contradict the
// actual first-page contents. A deployment current-view read needs only the
// first page; a version lookup must describe a complete result.
func (p cfDeploymentPageInfo) consistent(n int, complete bool) bool {
	if p.Count != nil && *p.Count != n {
		return false
	}
	if p.TotalPages != nil {
		pages := *p.TotalPages
		if pages < 0 || (pages == 0 && n > 0) || (pages > 1 && (n == 0 || complete)) {
			return false
		}
		if p.TotalCount != nil && ((pages <= 1 && *p.TotalCount != n) || (pages > 1 && *p.TotalCount <= n)) {
			return false
		}
	}
	return p.TotalCount == nil || (*p.TotalCount >= n && (!(complete || n == 0) || *p.TotalCount == n))
}

func decodeCFDeploymentEnvelope(body []byte) (cfDeploymentEnvelope, error) {
	var e cfDeploymentEnvelope
	// json/v2 rejects duplicate object keys by default. Do not include
	// decoder or provider errors in returned messages; they may contain
	// arbitrary response content, including build-time variables.
	if len(body) == 0 || len(body) > cloudflareDeploymentMaxBytes || json.Unmarshal(body, &e) != nil || !e.Success || len(e.Errors) != 0 || len(e.Result) == 0 || string(e.Result) == "null" {
		return cfDeploymentEnvelope{}, errors.New("Cloudflare metadata: unsuccessful or malformed response")
	}
	if e.ResultInfo.Page != nil && *e.ResultInfo.Page != 1 {
		return cfDeploymentEnvelope{}, errors.New("Cloudflare metadata: expected first page")
	}
	return e, nil
}

func cfBoundDeployment(expected, source model.DeploymentIdentity, observedAt time.Time) error {
	if expected != source || expected.Provider != "cloudflare" {
		return errors.New("Cloudflare metadata: source binding mismatch")
	}
	if _, err := model.ProjectDeployment(expected, true, nil, nil, nil, observedAt, time.Minute); err != nil {
		return fmt.Errorf("Cloudflare metadata binding: %w", err)
	}
	return nil
}

// DecodeCloudflareActiveDeployment decodes an already obtained, explicitly scoped
// List Worker Deployments response. The caller supplies the separately established
// scope of the authorized collection; identity equality isn't an API authentication
// mechanism. The first item is active per https://developers.cloudflare.com/api/workers/deployments/methods/list/.
// A genuine successful empty list returns nil,nil (no observed deployment); a
// malformed, incomplete or failed response returns an error, never an older
// deployment. This function never contacts Cloudflare or persists the raw data.
func DecodeCloudflareActiveDeployment(expected, source model.DeploymentIdentity, body []byte, observedAt time.Time) (*model.DeploymentSnapshot, error) {
	if err := cfBoundDeployment(expected, source, observedAt); err != nil {
		return nil, err
	}
	env, err := decodeCFDeploymentEnvelope(body)
	if err != nil {
		return nil, err
	}
	var result struct {
		Deployments []jsontext.Value `json:"deployments"`
	}
	if json.Unmarshal(env.Result, &result) != nil || result.Deployments == nil {
		return nil, errors.New("Cloudflare deployment list: missing or malformed deployments")
	}
	if !env.ResultInfo.consistent(len(result.Deployments), false) {
		return nil, errors.New("Cloudflare deployment list: inconsistent pagination")
	}
	if len(result.Deployments) == 0 {
		return nil, nil
	}
	var active struct {
		ID       string    `json:"id"`
		Created  time.Time `json:"created_on"`
		Strategy string    `json:"strategy"`
		Versions []struct {
			ID         string         `json:"version_id"`
			Percentage jsontext.Value `json:"percentage"`
		} `json:"versions"`
	}
	if json.Unmarshal(result.Deployments[0], &active) != nil || !cloudflareUUID.MatchString(active.ID) || active.Strategy != "percentage" || len(active.Versions) == 0 || len(active.Versions) > cloudflareVersionQueryLimit {
		return nil, errors.New("Cloudflare deployment list: malformed active deployment")
	}
	snapshot := model.DeploymentSnapshot{Identity: expected, DeploymentID: active.ID, EvidenceID: active.ID, DeployedAt: active.Created, ObservedAt: observedAt, Versions: make([]model.DeployedVersion, 0, len(active.Versions))}
	for _, v := range active.Versions {
		points, ok := cfTrafficPoints(string(v.Percentage))
		if !ok || !cloudflareUUID.MatchString(v.ID) {
			return nil, errors.New("Cloudflare deployment list: invalid version or allocation")
		}
		snapshot.Versions = append(snapshot.Versions, model.DeployedVersion{VersionID: v.ID, TrafficBasisPoints: &points})
	}
	fetch := model.DeploymentFetch{Identity: expected, FinishedAt: observedAt, Result: model.DeploymentFetchSuccess}
	p, err := model.ProjectDeployment(expected, true, &snapshot, &fetch, nil, observedAt, time.Minute)
	if err != nil {
		return nil, fmt.Errorf("Cloudflare active deployment: %w", err)
	}
	return p.LastSuccessful, nil
}

// The provider uses decimal percentages. Convert exactly to integer basis
// points, accepting trailing zeros but rejecting unsupported precision or
// noncanonical representations rather than rounding an observed allocation.
func cfTrafficPoints(raw string) (int, bool) {
	if len(raw) > 32 || !cloudflarePercentage.MatchString(raw) {
		return 0, false
	}
	whole, frac, _ := strings.Cut(raw, ".")
	n, err := strconv.Atoi(whole)
	if err != nil || n > 100 {
		return 0, false
	}
	frac = strings.TrimRight(frac, "0")
	if len(frac) > 2 {
		return 0, false
	}
	f := 0
	if frac != "" {
		f, err = strconv.Atoi(frac)
		if err != nil {
			return 0, false
		}
		if len(frac) == 1 {
			f *= 10
		}
	}
	points := n*100 + f
	return points, points <= 10000
}

type cfBuildRepository struct {
	Provider string `json:"provider_type"`
	Owner    string `json:"provider_account_name"`
	Repo     string `json:"repo_name"`
}

func (r cfBuildRepository) matches(repo string) bool {
	// Compare components, not a concatenation that accepts a slash in either.
	owner, name, ok := strings.Cut(repo, "/")
	return ok && r.Provider == "github" && owner == r.Owner && name == r.Repo
}

type cfVersionBuildRecord struct {
	BuildID  string `json:"build_uuid"`
	Outcome  string `json:"build_outcome"`
	Metadata struct {
		cfBuildRepository
		SHA jsontext.Value `json:"commit_hash"`
	} `json:"build_trigger_metadata"`
	Trigger struct {
		WorkerTag  string            `json:"external_script_id"`
		Repository cfBuildRepository `json:"repo_connection"`
	} `json:"trigger"`
}

// DecodeCloudflareVersionBuilds decodes one complete version-keyed build lookup
// for the exact active versions from DecodeCloudflareActiveDeployment. The
// independently established Worker tag and repository must agree with the
// returned trigger and build metadata. The caller is responsible for obtaining
// the account, Worker tag and exact query via an authorized read-only collector.
// Missing records remain absent; mismatched/malformed records are represented
// by an empty rejected record, without retaining their raw IDs or other fields.
// No network requests or storage are performed here.
func DecodeCloudflareVersionBuilds(expected, source model.DeploymentIdentity, workerTag string, snapshot *model.DeploymentSnapshot, queriedVersionIDs []string, body []byte, observedAt time.Time) (*model.CloudflareBuildLookup, error) {
	if err := cfBoundDeployment(expected, source, observedAt); err != nil {
		return nil, err
	}
	if !cloudflareWorkerTag.MatchString(workerTag) || snapshot == nil || snapshot.Identity != expected || observedAt.Before(snapshot.ObservedAt) || len(queriedVersionIDs) == 0 || len(queriedVersionIDs) > cloudflareVersionQueryLimit || len(queriedVersionIDs) != len(snapshot.Versions) {
		return nil, errors.New("Cloudflare build lookup: invalid snapshot or query binding")
	}
	fetch := model.DeploymentFetch{Identity: expected, FinishedAt: snapshot.ObservedAt, Result: model.DeploymentFetchSuccess}
	if _, err := model.ProjectDeployment(expected, true, snapshot, &fetch, nil, observedAt, time.Minute); err != nil {
		return nil, fmt.Errorf("Cloudflare build lookup snapshot: %w", err)
	}
	live := make(map[string]bool, len(snapshot.Versions))
	for _, v := range snapshot.Versions {
		if !cloudflareUUID.MatchString(v.VersionID) || v.CommitEvidence != nil {
			return nil, errors.New("Cloudflare build lookup: invalid active version")
		}
		live[v.VersionID] = true
	}
	queried := make(map[string]bool, len(queriedVersionIDs))
	for _, v := range queriedVersionIDs {
		if !live[v] || queried[v] {
			return nil, errors.New("Cloudflare build lookup: query differs from active versions")
		}
		queried[v] = true
	}
	env, err := decodeCFDeploymentEnvelope(body)
	if err != nil {
		return nil, err
	}
	var result struct {
		Builds map[string]jsontext.Value `json:"builds"`
	}
	if json.Unmarshal(env.Result, &result) != nil || result.Builds == nil {
		return nil, errors.New("Cloudflare build lookup: missing or malformed build map")
	}
	if !env.ResultInfo.consistent(len(result.Builds), true) {
		return nil, errors.New("Cloudflare build lookup: incomplete or inconsistent pagination")
	}
	lookup := model.CloudflareBuildLookup{State: model.CloudflareBuildLookupSuccess, Records: make(map[string]model.CloudflareVersionBuild, len(result.Builds))}
	for version, raw := range result.Builds {
		if !queried[version] {
			return nil, errors.New("Cloudflare build lookup: unrequested version")
		}
		var record cfVersionBuildRecord
		if json.Unmarshal(raw, &record) != nil || !cloudflareUUID.MatchString(record.BuildID) || record.Trigger.WorkerTag != workerTag || !record.Metadata.cfBuildRepository.matches(expected.Repository) || !record.Trigger.Repository.matches(expected.Repository) {
			lookup.Records[version] = model.CloudflareVersionBuild{}
			continue
		}
		var sha string
		if len(record.Metadata.SHA) != 0 && string(record.Metadata.SHA) != "null" {
			if json.Unmarshal(record.Metadata.SHA, &sha) != nil || (sha != "" && (!cloudflareSHA.MatchString(sha) || sha == strings.Repeat("0", 40))) {
				// Keep the missing/rejected distinction without retaining arbitrary
				// provider text. The model rejects this fixed non-SHA sentinel.
				sha = "invalid"
			}
		}
		outcome := model.CloudflareBuildOutcomeUnknown
		switch record.Outcome {
		case "success":
			outcome = model.CloudflareBuildOutcomeSuccess
		case "fail", "skipped", "cancelled", "terminated":
			outcome = model.CloudflareBuildOutcomeNonSuccess
		}
		lookup.Records[version] = model.CloudflareVersionBuild{Identity: expected, VersionID: version, BuildID: record.BuildID, SHA: sha, Outcome: outcome, ObservedAt: observedAt}
	}
	return &lookup, nil
}
