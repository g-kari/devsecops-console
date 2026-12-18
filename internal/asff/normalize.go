// Package asff projects one bounded Security Hub CSPM response without accessing AWS.
package asff

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/g-kari/dependabot-alert-notice/internal/awswire"
)

const (
	maxResources  = 32
	maxIdentifier = 1024
)

var (
	// ErrScope indicates a finding or resource outside the explicitly authorized scope.
	ErrScope = errors.New("ASFF scope mismatch")
	// ErrConflict indicates inconsistent observations with the same source clock.
	ErrConflict = errors.New("ASFF conflicting observations at the same update time")
	// ErrMalformed indicates invalid or oversized ASFF JSON.
	ErrMalformed = errors.New("ASFF input malformed or outside supported bounds")
	productPart  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`)
	resourceType = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9]{0,127}$`)
)

// Scope is one approved AWS account, partition and source region, not a hub-wide scope.
type Scope = awswire.Scope

// Observation retains source state separately from local remediation and stores no free text.
type Observation struct {
	Key                           string
	Scope                         Scope
	ProductKey                    string
	NativeKey                     string
	ResourceKeys, AssetKeys, CVEs []string
	Product, DetectorKey, TypeKey string
	CreatedAt                     time.Time
	ProviderUpdatedAt             time.Time
	Severity                      string
	RecordState                   string
	WorkflowStatus                string
	SeverityAmbiguous             bool
	WorkflowAmbiguous             bool
	TypeAmbiguous                 bool
}

// Page distinguishes pagination from inventory completeness. This adapter never asserts
// full inventory coverage, even for a successful last page.
type Page struct {
	Observations []Observation
	HasMore      bool
}

type awsFinding struct {
	SchemaVersion   string
	AwsAccountId    string
	Region          string
	ProductArn      string
	Id              string
	GeneratorId     string
	CreatedAt       string
	Types           []string
	Vulnerabilities []*struct{ Id string }
	UpdatedAt       string
	Severity        struct{ Label string }
	RecordState     string
	Workflow        struct{ Status string }
	Resources       []struct {
		Type      string
		Id        string
		Partition string
		Region    string
	}
}

// Version identifies a source finding at one provider update time.
func (o Observation) Version() (string, time.Time) { return o.Key, o.ProviderUpdatedAt }

// ParsePage projects one successful ASFF HTTP JSON page.
func ParsePage(payload []byte, scope Scope) (Page, error) {
	return ParsePages([][]byte{payload}, scope)
}

// ParsePages validates all versions across a bounded set of offline pages.
func ParsePages(pages [][]byte, scope Scope) (Page, error) {
	if !scope.Valid() {
		return Page{}, ErrScope
	}
	items, more, ok := awswire.DecodePages[awsFinding](pages, "Findings")
	if !ok {
		return Page{}, ErrMalformed
	}
	obs, err := awswire.Latest(items, func(f awsFinding) (Observation, error) { return project(f, scope) }, PreferObservation)
	if err != nil {
		return Page{}, fmt.Errorf("ASFF: %w", err)
	}
	return Page{Observations: obs, HasMore: more}, nil
}

// PreferObservation keeps newer source evidence; replay is a no-op and conflicting
// provider states at the same timestamp are not resolved by arrival order.
// Customer-side severity, workflow and type changes at equal provider time are
// presented as ambiguous, because AWS does not bump UpdatedAt for those.
func PreferObservation(current, incoming Observation) (Observation, error) {
	if current.Key == "" || current.Key != incoming.Key || current.Scope != incoming.Scope ||
		current.ProductKey != incoming.ProductKey || current.NativeKey != incoming.NativeKey {
		return Observation{}, ErrScope
	}
	if incoming.ProviderUpdatedAt.After(current.ProviderUpdatedAt) {
		return incoming, nil
	}
	if incoming.ProviderUpdatedAt.Before(current.ProviderUpdatedAt) {
		return current, nil
	}
	if !current.CreatedAt.Equal(incoming.CreatedAt) ||
		current.RecordState != incoming.RecordState || !slices.Equal(current.ResourceKeys, incoming.ResourceKeys) ||
		!slices.Equal(current.CVEs, incoming.CVEs) {
		return Observation{}, ErrConflict
	}
	// AWS BatchUpdateFindings can change these customer-side fields independently
	// of the provider's UpdatedAt. Keep ambiguity rather than inventing recency.
	if current.TypeKey != incoming.TypeKey || current.TypeAmbiguous || incoming.TypeAmbiguous {
		current.TypeKey, current.TypeAmbiguous = "", true
	}
	if current.Severity != incoming.Severity || current.SeverityAmbiguous || incoming.SeverityAmbiguous {
		current.Severity, current.SeverityAmbiguous = "UNKNOWN", true
	}
	if current.WorkflowStatus != incoming.WorkflowStatus || current.WorkflowAmbiguous || incoming.WorkflowAmbiguous {
		current.WorkflowStatus, current.WorkflowAmbiguous = "UNKNOWN", true
	}

	return current, nil
}

func project(f awsFinding, scope Scope) (Observation, error) {
	product, ok := scope.SplitARN(f.ProductArn)
	if !ok || product[2] != "securityhub" || product[3] != scope.Region || f.AwsAccountId != scope.Account ||
		(f.Region != "" && f.Region != scope.Region) || (product[4] != "" && product[4] != scope.Account) {
		return Observation{}, ErrScope
	}
	parts := strings.Split(product[5], "/")
	if len(parts) != 3 || parts[0] != "product" || !productPart.MatchString(parts[1]) || !productPart.MatchString(parts[2]) ||
		(parts[1] == "aws" && product[4] != "") {
		return Observation{}, errors.New("ASFF product identifier unsupported")
	}
	if f.SchemaVersion != "2018-10-08" || !validIdentifier(f.Id) || !validIdentifier(f.GeneratorId) ||
		len(f.Resources) == 0 || len(f.Resources) > maxResources {
		return Observation{}, errors.New("ASFF core fields missing or outside supported bounds")
	}
	t, err := time.Parse(time.RFC3339Nano, f.UpdatedAt)
	if err != nil || t.IsZero() {
		return Observation{}, errors.New("ASFF provider update clock invalid")
	}
	created, err := time.Parse(time.RFC3339Nano, f.CreatedAt)
	if err != nil || created.IsZero() || created.After(t) {
		return Observation{}, ErrMalformed
	}
	var tool, detectorKey string
	var cves []string
	if strings.HasPrefix(f.Id, "arn:") {
		if _, ok := scope.RegionalARN(f.Id); !ok {
			return Observation{}, ErrScope
		}
	}
	switch product[5] {
	case "product/aws/guardduty":
		tool = "GuardDuty"
		detector, _, ok := scope.GuardDutyIDs(f.Id)
		if !ok || f.GeneratorId != strings.SplitN(f.Id, "/finding/", 2)[0] {
			return Observation{}, ErrScope
		}
		detectorKey = scope.DetectorKey(detector)
	case "product/aws/inspector":
		tool = "Inspector"
		if !scope.InspectorFinding(f.Id) {
			return Observation{}, ErrScope
		}
	default:
		tool = "Security Hub CSPM"
	}
	if len(f.Vulnerabilities) > 128 {
		return Observation{}, ErrMalformed
	}
	for _, v := range f.Vulnerabilities {
		if v == nil || !validIdentifier(v.Id) {
			return Observation{}, ErrMalformed
		}
		if tool == "Inspector" && awswire.ValidCVE(v.Id) {
			cves = append(cves, v.Id)
		}
	}
	slices.Sort(cves)
	p := awswire.Hash(f.ProductArn)
	n := awswire.Hash(f.Id)
	var assets []string
	r := make([]string, 0, len(f.Resources))
	for _, v := range f.Resources {
		if (v.Partition != "" && v.Partition != scope.Partition) || (v.Region != "" && v.Region != scope.Region) {
			return Observation{}, ErrScope
		}
		if v.Id == "" || len(v.Id) > maxIdentifier || !resourceType.MatchString(v.Type) {
			return Observation{}, errors.New("ASFF asset identity invalid")
		}
		if !scope.RegionalResource(v.Id, v.Type) {
			return Observation{}, ErrScope
		}
		assets = append(assets, scope.AssetKey(v.Id))
		r = append(r, awswire.Hash(scope.Partition, scope.Account, scope.Region, v.Type, v.Id))
	}
	slices.Sort(assets)
	slices.Sort(r)
	return Observation{
		Key:   awswire.Hash("security-hub-asff/v1", scope.Partition, scope.Account, scope.Region, p, n),
		Scope: scope, AssetKeys: slices.Compact(assets), ResourceKeys: slices.Compact(r), CVEs: slices.Compact(cves),
		Product: tool, DetectorKey: detectorKey, TypeKey: awswire.TypeKey(f.Types),
		CreatedAt: created.UTC(), ProductKey: p, NativeKey: n, ProviderUpdatedAt: t.UTC(),
		Severity:       canonical(f.Severity.Label, "INFORMATIONAL", "LOW", "MEDIUM", "HIGH", "CRITICAL"),
		RecordState:    canonical(f.RecordState, "ACTIVE", "ARCHIVED"),
		WorkflowStatus: canonical(f.Workflow.Status, "NEW", "NOTIFIED", "SUPPRESSED", "RESOLVED"),
	}, nil
}

func validIdentifier(s string) bool {
	return len(s) <= maxIdentifier && strings.TrimSpace(s) != "" && !strings.ContainsRune(s, unicode.ReplacementChar) && !strings.ContainsFunc(s, unicode.IsControl)
}

func canonical(s string, valid ...string) string {
	if slices.Contains(valid, s) {
		return s
	}
	return "UNKNOWN"
}
