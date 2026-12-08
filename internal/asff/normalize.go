// Package asff projects one bounded Security Hub CSPM response without accessing AWS.
package asff

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"
)

const (
	maxPageBytes  = 2 << 20
	maxFindings   = 100
	maxResources  = 32
	maxIdentifier = 1024
)

var (
	// ErrScope indicates a finding or resource outside the explicitly authorized scope.
	ErrScope = errors.New("ASFF scope mismatch")
	// ErrConflict indicates inconsistent observations with the same source clock.
	ErrConflict  = errors.New("ASFF conflicting observations at the same update time")
	accountID    = regexp.MustCompile(`^[0-9]{12}$`)
	regionCode   = regexp.MustCompile(`^[a-z]{2}(?:-[a-z0-9]+)+-[0-9]+$`)
	productPart  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`)
	resourceType = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9]{0,127}$`)
)

// Scope is one approved AWS account, partition and source region, not a hub-wide scope.
type Scope struct {
	Partition string
	Account   string
	Region    string
}

// Observation retains source state separately from local remediation and stores no free text.
type Observation struct {
	Key               string
	Scope             Scope
	ProductKey        string
	NativeKey         string
	ResourceKeys      []string
	ProviderUpdatedAt time.Time
	Severity          string
	RecordState       string
	WorkflowStatus    string
	SeverityAmbiguous bool
	WorkflowAmbiguous bool
}

// Page distinguishes pagination from inventory completeness. This adapter never asserts
// full inventory coverage, even for a successful last page.
type Page struct {
	Observations []Observation
	HasMore      bool
}

type awsFinding struct {
	SchemaVersion string
	AwsAccountId  string
	Region        string
	ProductArn    string
	Id            string
	UpdatedAt     string
	Severity      struct{ Label string }
	RecordState   string
	Workflow      struct{ Status string }
	Resources     []struct {
		Type      string
		Id        string
		Partition string
		Region    string
	}
}

// ParsePage projects a GetFindings response. Unsupported inputs fail the whole page;
// unknown AWS fields are deliberately discarded instead of retained in the result.
func ParsePage(b []byte, scope Scope) (Page, error) {
	if !validScope(scope) {
		return Page{}, ErrScope
	}
	if len(b) == 0 || len(b) > maxPageBytes {
		return Page{}, errors.New("ASFF page size out of bounds")
	}
	var wire struct {
		Findings  []awsFinding
		NextToken *string
	}
	if err := json.Unmarshal(bytes.TrimSpace(b), &wire); err != nil || wire.Findings == nil {
		// Keep decoding error messages static; field names/values can contain private data.
		return Page{}, errors.New("ASFF page must be a GetFindings JSON object")
	}
	if len(wire.Findings) > maxFindings {
		return Page{}, errors.New("ASFF finding count out of bounds")
	}
	out := Page{Observations: make([]Observation, 0, len(wire.Findings))}
	if wire.NextToken != nil {
		if len(*wire.NextToken) == 0 || len(*wire.NextToken) > 8192 {
			return Page{}, errors.New("ASFF pagination marker invalid")
		}
		out.HasMore = true
	}
	// Validate all versions before selecting the newest one, so a contradiction
	// at an older timestamp cannot be hidden by the order of records in the page.
	type point struct {
		key  string
		when time.Time
	}
	observations := make(map[point]Observation, len(wire.Findings))
	for i, f := range wire.Findings {
		o, err := project(f, scope)
		if err != nil {
			return Page{}, fmt.Errorf("ASFF finding %d: %w", i, err)
		}
		p := point{o.Key, o.ProviderUpdatedAt}
		if old, ok := observations[p]; ok {
			o, err = PreferObservation(old, o)
			if err != nil {
				return Page{}, fmt.Errorf("ASFF finding %d: %w", i, err)
			}
		}
		observations[p] = o
	}
	newest := make(map[string]Observation, len(observations))
	for _, o := range observations {
		if old, ok := newest[o.Key]; !ok || o.ProviderUpdatedAt.After(old.ProviderUpdatedAt) {
			newest[o.Key] = o
		}
	}
	for _, o := range newest {
		out.Observations = append(out.Observations, o)
	}
	slices.SortFunc(out.Observations, func(a, b Observation) int { return strings.Compare(a.Key, b.Key) })
	return out, nil
}

// PreferObservation keeps newer source evidence; replay is a no-op and conflicting
// provider states at the same timestamp are not resolved by arrival order.
// Customer-side severity and workflow changes at equal provider time are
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
	if current.RecordState != incoming.RecordState || !slices.Equal(current.ResourceKeys, incoming.ResourceKeys) {
		return Observation{}, ErrConflict
	}
	// AWS BatchUpdateFindings can change these customer-side fields independently
	// of the provider's UpdatedAt. Keep ambiguity rather than inventing recency.
	if current.Severity != incoming.Severity || current.SeverityAmbiguous || incoming.SeverityAmbiguous {
		current.Severity, current.SeverityAmbiguous = "UNKNOWN", true
	}
	if current.WorkflowStatus != incoming.WorkflowStatus || current.WorkflowAmbiguous || incoming.WorkflowAmbiguous {
		current.WorkflowStatus, current.WorkflowAmbiguous = "UNKNOWN", true
	}

	return current, nil
}

func validScope(s Scope) bool {
	if !accountID.MatchString(s.Account) || !regionCode.MatchString(s.Region) {
		return false
	}
	switch s.Partition {
	case "aws":
		return !strings.HasPrefix(s.Region, "cn-") && !strings.HasPrefix(s.Region, "us-gov-") && !strings.HasPrefix(s.Region, "us-iso")
	case "aws-cn":
		return strings.HasPrefix(s.Region, "cn-")
	case "aws-us-gov":
		return strings.HasPrefix(s.Region, "us-gov-")
	}
	return false
}

func project(f awsFinding, scope Scope) (Observation, error) {
	product := strings.SplitN(f.ProductArn, ":", 6)
	if len(product) != 6 || product[0] != "arn" || product[1] != scope.Partition ||
		product[2] != "securityhub" || product[3] != scope.Region || f.AwsAccountId != scope.Account ||
		(f.Region != "" && f.Region != scope.Region) ||
		(product[4] != "" && !accountID.MatchString(product[4])) {
		return Observation{}, ErrScope
	}
	parts := strings.Split(product[5], "/")
	if len(parts) != 3 || parts[0] != "product" || !productPart.MatchString(parts[1]) || !productPart.MatchString(parts[2]) ||
		(parts[1] == "aws" && product[4] != "") {
		return Observation{}, errors.New("ASFF product identifier unsupported")
	}
	if f.SchemaVersion != "2018-10-08" || f.Id == "" || len(f.Id) > maxIdentifier ||
		len(f.Resources) == 0 || len(f.Resources) > maxResources {
		return Observation{}, errors.New("ASFF core fields missing or outside supported bounds")
	}
	t, err := time.Parse(time.RFC3339Nano, f.UpdatedAt)
	if err != nil || t.IsZero() {
		return Observation{}, errors.New("ASFF provider update clock invalid")
	}
	p := hash(f.ProductArn)
	n := hash(f.Id)
	r := make([]string, 0, len(f.Resources))
	for _, v := range f.Resources {
		if (v.Partition != "" && v.Partition != scope.Partition) || (v.Region != "" && v.Region != scope.Region) {
			return Observation{}, ErrScope
		}
		if v.Id == "" || len(v.Id) > maxIdentifier || !resourceType.MatchString(v.Type) {
			return Observation{}, errors.New("ASFF asset identity invalid")
		}
		if strings.HasPrefix(v.Id, "arn:") {
			arn := strings.SplitN(v.Id, ":", 6)
			if len(arn) != 6 || arn[1] != scope.Partition || arn[2] == "" || arn[5] == "" ||
				(arn[3] != "" && arn[3] != scope.Region) || (arn[4] != "" && arn[4] != scope.Account) {
				return Observation{}, ErrScope
			}
		}
		r = append(r, hash(scope.Partition, scope.Account, scope.Region, v.Type, v.Id))
	}
	slices.Sort(r)
	return Observation{
		Key:   hash("security-hub-asff/v1", scope.Partition, scope.Account, scope.Region, p, n),
		Scope: scope, ProductKey: p, NativeKey: n, ResourceKeys: slices.Compact(r), ProviderUpdatedAt: t.UTC(),
		Severity:       canonical(f.Severity.Label, "INFORMATIONAL", "LOW", "MEDIUM", "HIGH", "CRITICAL"),
		RecordState:    canonical(f.RecordState, "ACTIVE", "ARCHIVED"),
		WorkflowStatus: canonical(f.Workflow.Status, "NEW", "NOTIFIED", "SUPPRESSED", "RESOLVED"),
	}, nil
}

func canonical(s string, valid ...string) string {
	if slices.Contains(valid, s) {
		return s
	}
	return "UNKNOWN"
}

func hash(parts ...string) string {
	b, _ := json.Marshal(parts) // a string slice always marshals to JSON
	v := sha256.Sum256(b)
	return hex.EncodeToString(v[:])
}
