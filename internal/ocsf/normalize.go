// Package ocsf projects a bounded subset of AWS Security Hub OCSF data without
// connecting to AWS or interpreting source status as local triage.
package ocsf

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/awswire"
)

const (
	maxResources       = 32
	maxVulnerabilities = 128
)

var (
	ErrScope       = errors.New("OCSF scope mismatch")
	ErrMalformed   = errors.New("OCSF input malformed or outside supported bounds")
	ErrUnsupported = errors.New("OCSF finding class, version or product is not supported")
	ErrConflict    = errors.New("OCSF provider evidence conflicts at the same update time")
)

// Scope is one trusted source account, partition and region supplied by the caller.
type Scope = awswire.Scope

// Observation exposes only scoped, deterministic identity keys and selected
// normalized attributes. SourceStatus never changes persisted local remediation.
type Observation struct {
	Key                                string
	Scope                              Scope
	ProductKey, NativeKey              string
	Product, DetectorKey, TypeKey      string
	ResourceKeys, AssetKeys, CVEs      []string
	CreatedAt, ProviderUpdatedAt       time.Time
	Severity, SourceStatus             string
	SeverityAmbiguous, StatusAmbiguous bool
}

// Page is one observation window; neither an empty page nor !HasMore asserts coverage.
type Page struct {
	Observations []Observation
	HasMore      bool
}

type wireFinding struct {
	Class    int  `json:"class_uid"`
	Severity *int `json:"severity_id"`
	Status   *int `json:"status_id"`
	Cloud    struct {
		Account   wireAccount `json:"account"`
		Partition string      `json:"cloud_partition"`
		Provider  string      `json:"provider"`
		Region    string      `json:"region"`
	} `json:"cloud"`
	Metadata struct {
		Version string `json:"version"`
		Product struct {
			UID string `json:"uid"`
		} `json:"product"`
	} `json:"metadata"`
	Finding struct {
		UID        string   `json:"uid"`
		Types      []string `json:"types"`
		UIDAlt     string   `json:"uid_alt"`
		Created    *int64   `json:"created_time"`
		CreatedDT  *string  `json:"created_time_dt"`
		Modified   *int64   `json:"modified_time"`
		ModifiedDT *string  `json:"modified_time_dt"`
	} `json:"finding_info"`
	Resources []struct {
		UID       string          `json:"uid"`
		UIDAlt    json.RawMessage `json:"uid_alt"`
		Type      string          `json:"type"`
		Partition string          `json:"cloud_partition"`
		Region    string          `json:"region"`
		Owner     struct {
			Account wireAccount `json:"account"`
		} `json:"owner"`
	} `json:"resources"`
	Vulnerabilities []*struct {
		CVE *struct {
			UID string `json:"uid"`
		} `json:"cve"`
	} `json:"vulnerabilities"`
}

type wireAccount struct {
	UID string `json:"uid"`
}

// Version identifies a source finding at one provider update time.
func (o Observation) Version() (string, time.Time) { return o.Key, o.ProviderUpdatedAt }

// ParsePage projects one successful OCSF HTTP JSON page.
func ParsePage(payload []byte, scope Scope) (Page, error) {
	return ParsePages([][]byte{payload}, scope)
}

// ParsePages validates all versions across a bounded set of offline pages.
func ParsePages(pages [][]byte, scope Scope) (Page, error) {
	if !scope.Valid() {
		return Page{}, ErrScope
	}
	items, more, ok := awswire.DecodePages[wireFinding](pages, "Findings")
	if !ok {
		return Page{}, ErrMalformed
	}
	obs, err := awswire.Latest(items, func(f wireFinding) (Observation, error) { return project(f, scope) }, PreferObservation)
	if err != nil {
		return Page{}, fmt.Errorf("OCSF: %w", err)
	}
	return Page{Observations: obs, HasMore: more}, nil
}

// PreferObservation compares already normalized evidence for a single finding.
// AWS may change source severity or status without moving the provider's clock.
func PreferObservation(current, incoming Observation) (Observation, error) {
	if current.Key == "" || current.Key != incoming.Key || current.Scope != incoming.Scope || current.ProductKey != incoming.ProductKey || current.NativeKey != incoming.NativeKey {
		return Observation{}, ErrScope
	}
	if incoming.ProviderUpdatedAt.After(current.ProviderUpdatedAt) {
		return incoming, nil
	}
	if incoming.ProviderUpdatedAt.Before(current.ProviderUpdatedAt) {
		return current, nil
	}
	if current.TypeKey != incoming.TypeKey || !current.CreatedAt.Equal(incoming.CreatedAt) ||
		!slices.Equal(current.ResourceKeys, incoming.ResourceKeys) || !slices.Equal(current.CVEs, incoming.CVEs) {
		return Observation{}, ErrConflict
	}
	if current.Severity != incoming.Severity || current.SeverityAmbiguous || incoming.SeverityAmbiguous {
		current.Severity, current.SeverityAmbiguous = "UNKNOWN", true
	}
	if current.SourceStatus != incoming.SourceStatus || current.StatusAmbiguous || incoming.StatusAmbiguous {
		current.SourceStatus, current.StatusAmbiguous = "UNKNOWN", true
	}
	return current, nil
}

func project(f wireFinding, s Scope) (Observation, error) {
	if f.Metadata.Version != "1.6.0" {
		return Observation{}, ErrUnsupported
	}
	if f.Cloud.Account.UID != s.Account || f.Cloud.Region != s.Region || f.Cloud.Provider != "AWS" || (f.Cloud.Partition != "" && f.Cloud.Partition != s.Partition) {
		return Observation{}, ErrScope
	}
	product, ok := s.SplitARN(f.Metadata.Product.UID)
	if !ok || product[2] != "securityhub" || product[3] != s.Region || product[4] != "" {
		return Observation{}, ErrScope
	}
	if len(f.Resources) == 0 || len(f.Resources) > maxResources {
		return Observation{}, ErrMalformed
	}
	var tool, detectorKey, typeKey string
	switch {
	case product[5] == "productv2/aws/inspector" && f.Class == 2002:
		tool = "Inspector"
		if !s.InspectorFinding(f.Finding.UID) {
			return Observation{}, ErrScope
		}
		if len(f.Vulnerabilities) == 0 || len(f.Vulnerabilities) > maxVulnerabilities {
			return Observation{}, ErrMalformed
		}
	case product[5] == "productv2/aws/guardduty" && f.Class == 2004:
		tool = "GuardDuty"
		detector, id, ok := s.GuardDutyIDs(f.Finding.UID)
		if !ok || (f.Finding.UIDAlt != "" && f.Finding.UIDAlt != id) {
			return Observation{}, ErrScope
		}
		if len(f.Vulnerabilities) != 0 {
			return Observation{}, ErrUnsupported
		}
		detectorKey = s.DetectorKey(detector)
		typeKey = awswire.TypeKey(f.Finding.Types)
	default:
		return Observation{}, ErrUnsupported
	}
	updated, err := providerClock(f.Finding.Modified, f.Finding.ModifiedDT)
	if err != nil {
		return Observation{}, err
	}
	var created time.Time
	if f.Finding.Created != nil || f.Finding.CreatedDT != nil {
		created, err = providerClock(f.Finding.Created, f.Finding.CreatedDT)
		if err != nil || created.After(updated) {
			return Observation{}, ErrMalformed
		}
	}

	productKey, nativeKey := awswire.Hash(f.Metadata.Product.UID), awswire.Hash(f.Finding.UID)
	o := Observation{Key: awswire.Hash("security-hub-ocsf-1.6/v1", s.Partition, s.Account, s.Region, productKey, nativeKey),
		Scope: s, Product: tool, DetectorKey: detectorKey, TypeKey: typeKey,
		ProductKey: productKey, NativeKey: nativeKey, CreatedAt: created, ProviderUpdatedAt: updated,
		Severity:     enum(f.Severity, "UNKNOWN", "INFORMATIONAL", "LOW", "MEDIUM", "HIGH", "CRITICAL", "FATAL"),
		SourceStatus: enum(f.Status, "UNKNOWN", "NEW", "IN_PROGRESS", "SUPPRESSED", "RESOLVED", "ARCHIVED", "DELETED"),
	}
	for _, r := range f.Resources {
		arn, ok := resourceARN(r.UID, r.UIDAlt, r.Type, s)
		if !ok || (r.Region != "" && r.Region != s.Region) || (r.Partition != "" && r.Partition != s.Partition) ||
			(r.Owner.Account.UID != "" && r.Owner.Account.UID != s.Account) {
			return Observation{}, ErrScope
		}
		o.AssetKeys = append(o.AssetKeys, s.AssetKey(arn))
		o.ResourceKeys = append(o.ResourceKeys, awswire.Hash("security-hub-ocsf-resource/v1", s.Partition, s.Account, s.Region, arn))
	}
	for _, v := range f.Vulnerabilities {
		if v == nil {
			return Observation{}, ErrMalformed
		}
		if v.CVE == nil {
			continue
		}
		if !awswire.ValidCVE(v.CVE.UID) {
			return Observation{}, ErrMalformed
		}
		o.CVEs = append(o.CVEs, v.CVE.UID)
	}
	slices.Sort(o.AssetKeys)
	o.AssetKeys = slices.Compact(o.AssetKeys)
	slices.Sort(o.ResourceKeys)
	slices.Sort(o.CVEs)
	o.ResourceKeys, o.CVEs = slices.Compact(o.ResourceKeys), slices.Compact(o.CVEs)
	return o, nil
}

// A supplied uid_alt must be a scoped ARN for exactly the same resource.
// A short uid alone cannot establish an account or region.
func resourceARN(uid string, alt json.RawMessage, kind string, s Scope) (string, bool) {
	arn := uid
	if alt != nil {
		var value string
		if err := json.Unmarshal(alt, &value); err != nil {
			return "", false
		}
		arn = value
	}
	parts, ok := s.RegionalARN(arn)
	if !ok {
		return "", false
	}
	id, ok := awswire.ResourceID(kind, parts[2], parts[5])
	return arn, ok && (uid == arn || uid == id)
}

func providerClock(ms *int64, dt *string) (time.Time, error) {
	var value int64
	if dt != nil {
		t, err := time.Parse(time.RFC3339Nano, *dt)
		if err != nil || t.Year() < 1970 || t.Year() > 9999 {
			return time.Time{}, ErrMalformed
		}
		value = t.UnixMilli()
	}
	if ms != nil {
		if dt != nil && *ms != value {
			return time.Time{}, ErrMalformed
		}
		value = *ms
	}
	// Compare at the common precision of both wire encodings.
	if value <= 0 || value > 253402300799999 {
		return time.Time{}, ErrMalformed
	}
	return time.UnixMilli(value).UTC(), nil
}

func enum(id *int, labels ...string) string {
	if id == nil || *id < 1 || *id >= len(labels) {
		return "UNKNOWN"
	}
	return labels[*id]
}
