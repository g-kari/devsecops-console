package adapter

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/asff"
	"github.com/g-kari/dependabot-alert-notice/internal/awswire"
	"github.com/g-kari/dependabot-alert-notice/internal/guardduty"
	"github.com/g-kari/dependabot-alert-notice/internal/model"
	"github.com/g-kari/dependabot-alert-notice/internal/ocsf"
)

// AWSOptions supplies trusted collection metadata separately from AWS JSON.
// A zero StaleBefore leaves freshness unclassified.
type AWSOptions struct {
	Scope                   awswire.Scope
	RunID                   string
	ObservedAt, StaleBefore time.Time
}

// AWSEvidence keeps safe source attributes separate from common triage state.
type AWSEvidence struct {
	Partition, ProductKey, NativeKey, DetectorKey, TypeKey string
	CreatedAt, ProviderUpdatedAt                           time.Time
	Severity, RecordState, Status                          string
	SeverityAmbiguous, StatusAmbiguous                     bool
	TypeAmbiguous                                          bool `json:",omitempty"`
	CVEs                                                   []string
}

// AWSFinding pairs an asset-specific common finding with its source evidence.
type AWSFinding struct {
	model.SecurityFinding
	Evidence AWSEvidence
	Stale    bool
}

// AWSBatch covers only the supplied observation window. HasMore indicates
// that at least one input page carried a pagination marker.
type AWSBatch struct {
	Findings []AWSFinding
	HasMore  bool
}

var awsRunID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

func (o AWSOptions) validate() error {
	if !awsRunID.MatchString(o.RunID) || o.ObservedAt.IsZero() || o.StaleBefore.After(o.ObservedAt) {
		return errors.New("invalid AWS observation metadata")
	}
	return nil
}

// ParseASFF normalizes Security Hub CSPM GetFindings pages offline.
func ParseASFF(pages [][]byte, opts AWSOptions) (AWSBatch, error) {
	if err := opts.validate(); err != nil {
		return AWSBatch{}, err
	}
	p, err := asff.ParsePages(pages, opts.Scope)
	if err != nil {
		return AWSBatch{}, fmt.Errorf("normalize ASFF: %w", err)
	}
	batch := AWSBatch{HasMore: p.HasMore}
	for _, v := range p.Observations {
		e := AWSEvidence{
			ProductKey: v.ProductKey, NativeKey: v.NativeKey, DetectorKey: v.DetectorKey, TypeKey: v.TypeKey,
			CreatedAt: v.CreatedAt, ProviderUpdatedAt: v.ProviderUpdatedAt, CVEs: v.CVEs,
			Severity: v.Severity, RecordState: v.RecordState, Status: v.WorkflowStatus,
			SeverityAmbiguous: v.SeverityAmbiguous, StatusAmbiguous: v.WorkflowAmbiguous, TypeAmbiguous: v.TypeAmbiguous,
		}
		if err := batch.add(opts, "aws_securityhub_asff", v.Product, v.Key, v.AssetKeys, e); err != nil {
			return AWSBatch{}, err
		}
	}
	return batch, nil
}

// ParseOCSF normalizes Security Hub GetFindingsV2 pages offline.
func ParseOCSF(pages [][]byte, opts AWSOptions) (AWSBatch, error) {
	if err := opts.validate(); err != nil {
		return AWSBatch{}, err
	}
	p, err := ocsf.ParsePages(pages, opts.Scope)
	if err != nil {
		return AWSBatch{}, fmt.Errorf("normalize OCSF: %w", err)
	}
	batch := AWSBatch{HasMore: p.HasMore}
	for _, v := range p.Observations {
		e := AWSEvidence{
			ProductKey: v.ProductKey, NativeKey: v.NativeKey, DetectorKey: v.DetectorKey, TypeKey: v.TypeKey,
			CreatedAt: v.CreatedAt, ProviderUpdatedAt: v.ProviderUpdatedAt, CVEs: v.CVEs,
			Severity: v.Severity, Status: v.SourceStatus, SeverityAmbiguous: v.SeverityAmbiguous, StatusAmbiguous: v.StatusAmbiguous,
		}
		if err := batch.add(opts, "aws_securityhub_ocsf", v.Product, v.Key, v.AssetKeys, e); err != nil {
			return AWSBatch{}, err
		}
	}
	return batch, nil
}

// ParseGuardDuty normalizes direct GuardDuty GetFindings bodies offline.
func ParseGuardDuty(pages [][]byte, opts AWSOptions, detectorID string) (AWSBatch, error) {
	if err := opts.validate(); err != nil {
		return AWSBatch{}, err
	}
	obs, err := guardduty.ParsePages(pages, opts.Scope, detectorID)
	if err != nil {
		return AWSBatch{}, fmt.Errorf("normalize GuardDuty: %w", err)
	}
	var batch AWSBatch
	for _, v := range obs {
		e := AWSEvidence{
			ProductKey: awswire.Hash("guardduty/v1"), NativeKey: v.NativeKey, DetectorKey: v.DetectorKey, TypeKey: v.TypeKey,
			CreatedAt: v.CreatedAt, ProviderUpdatedAt: v.ProviderUpdatedAt, Severity: v.Severity, RecordState: v.RecordState,
		}
		if err := batch.add(opts, "aws_guardduty", "GuardDuty", v.Key, []string{v.AssetKey}, e); err != nil {
			return AWSBatch{}, err
		}
	}
	return batch, nil
}

func (b *AWSBatch) add(opts AWSOptions, source, product, key string, assets []string, e AWSEvidence) error {
	e.Partition = opts.Scope.Partition
	// A changed resource set is evidence, even for assets common to both sets.
	data, err := json.Marshal(struct {
		Key      string
		Assets   []string
		Evidence AWSEvidence
	}{key, assets, e})
	if err != nil {
		return errors.New("encode AWS evidence: unsupported timestamp")
	}
	digest := sha256.Sum256(data)
	fingerprint := hex.EncodeToString(digest[:])
	observed := opts.ObservedAt.UTC()
	for _, assetKey := range assets {
		a := model.Asset{
			ID: stableSecurityID("asset", "aws", assetKey), Type: "aws_resource", Provider: "aws",
			Account: opts.Scope.Account, Region: opts.Scope.Region, NativeID: assetKey,
		}
		f := model.Finding{
			ID: stableSecurityID("finding", source, key, a.ID), AssetID: a.ID, Category: "security",
			ToolName: product, Severity: awsSeverity(e.Severity), SourceStatus: awsStatus(e),
			TriageStatus: model.TriageStatusNew, FirstSeen: observed, LastSeen: observed,
		}
		switch product {
		case "GuardDuty":
			f.Category = "threat"
			// Full scoped native ARN plus detector links delivery paths without
			// substituting this correlation hint for either path's finding identity.
			f.CanonicalKey = awswire.Hash("guardduty-correlation/v1", e.DetectorKey, e.NativeKey)
		case "Inspector":
			f.Category = "vulnerability"
			if len(e.CVEs) == 1 {
				f.VulnerabilityID = e.CVEs[0]
			}
		}
		o := model.Observation{
			ID:     stableSecurityID("observation", f.ID, opts.RunID, fingerprint),
			Source: source, Account: a.Account, SourceFindingID: key, FindingID: f.ID,
			IngestRunID: opts.RunID, Fingerprint: fingerprint, ObservedAt: observed,
		}
		b.Findings = append(b.Findings, AWSFinding{
			SecurityFinding: model.SecurityFinding{Asset: a, Finding: f, Observation: o},
			Evidence:        e, Stale: !opts.StaleBefore.IsZero() && e.ProviderUpdatedAt.Before(opts.StaleBefore),
		})
	}
	return nil
}

func awsSeverity(label string) model.Severity {
	switch label {
	case "CRITICAL", "HIGH", "MEDIUM", "LOW":
		return model.Severity(strings.ToLower(label))
	case "FATAL":
		return model.SeverityCritical
	default:
		return "unknown"
	}
}

func awsStatus(e AWSEvidence) model.SourceStatus {
	if e.RecordState != "" && e.RecordState != "ACTIVE" {
		return model.SourceStatusUnknown
	}
	switch e.Status {
	case "NEW", "NOTIFIED", "IN_PROGRESS":
		return model.SourceStatusActive
	case "SUPPRESSED":
		return model.SourceStatusSuppressed
	case "RESOLVED":
		return model.SourceStatusResolved
	case "":
		if e.RecordState == "ACTIVE" {
			return model.SourceStatusActive
		}
	}
	return model.SourceStatusUnknown
}
