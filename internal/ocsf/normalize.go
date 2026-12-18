// Package ocsf projects a bounded subset of AWS Security Hub OCSF data without
// connecting to AWS or interpreting source status as local triage.
package ocsf

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/g-kari/dependabot-alert-notice/internal/awswire"
)

const (
	maxPageBytes       = 2 << 20
	maxFindings        = 100
	maxResources       = 32
	maxVulnerabilities = 128
	maxUID             = 1024
	maxDepth           = 48
)

var (
	ErrScope       = errors.New("OCSF scope mismatch")
	ErrMalformed   = errors.New("OCSF input malformed or outside supported bounds")
	ErrUnsupported = errors.New("OCSF finding class, version or product is not supported")
	ErrConflict    = errors.New("OCSF provider evidence conflicts at the same update time")

	accountID  = regexp.MustCompile(`^[0-9]{12}$`)
	regionCode = regexp.MustCompile(`^[a-z]{2}(?:-[a-z0-9]+)+-[0-9]+$`)
	arnService = regexp.MustCompile(`^[a-z0-9-]+$`)
	cveID      = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,12}$`)
)

// Scope is one trusted source account, partition and region supplied by the caller.
type Scope struct{ Partition, Account, Region string }

// Observation exposes only scoped, deterministic identity keys and selected
// normalized attributes. SourceStatus never changes persisted local remediation.
type Observation struct {
	Key                                string
	Scope                              Scope
	ProductKey, NativeKey              string
	ResourceKeys, CVEs                 []string
	ProviderUpdatedAt                  time.Time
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
		UID        string  `json:"uid"`
		Modified   *int64  `json:"modified_time"`
		ModifiedDT *string `json:"modified_time_dt"`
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

// ParsePage accepts one decoded HTTP GetFindingsV2 JSON page (not an SDK string
// representation, ASFF, or EventBridge envelope). A bad finding fails the whole page.
func ParsePage(payload []byte, scope Scope) (Page, error) {
	if !validScope(scope) {
		return Page{}, ErrScope
	}
	if len(payload) == 0 || len(payload) > maxPageBytes || !utf8.Valid(payload) || !uniqueJSON(payload) {
		return Page{}, ErrMalformed
	}
	var wire struct {
		Findings  []wireFinding `json:"Findings"`
		NextToken *string       `json:"NextToken"`
	}
	if err := json.Unmarshal(payload, &wire); err != nil || wire.Findings == nil || len(wire.Findings) > maxFindings {
		return Page{}, ErrMalformed
	}
	if wire.NextToken != nil && (strings.TrimSpace(*wire.NextToken) == "" || len(*wire.NextToken) > 8192) {
		return Page{}, ErrMalformed
	}

	type point struct {
		key string
		at  time.Time
	}
	observations := make(map[point]Observation, len(wire.Findings))
	for i, f := range wire.Findings {
		current, err := project(f, scope)
		if err != nil {
			return Page{}, fmt.Errorf("OCSF finding %d: %w", i, err)
		}
		p := point{current.Key, current.ProviderUpdatedAt}
		if prior, ok := observations[p]; ok {
			current, err = PreferObservation(prior, current)
			if err != nil {
				return Page{}, fmt.Errorf("OCSF finding %d: %w", i, err)
			}
		}
		observations[p] = current
	}
	newest := make(map[string]Observation, len(observations))
	for _, v := range observations {
		if old, ok := newest[v.Key]; !ok || old.ProviderUpdatedAt.Before(v.ProviderUpdatedAt) {
			newest[v.Key] = v
		}
	}
	out := Page{Observations: make([]Observation, 0, len(newest)), HasMore: wire.NextToken != nil}
	for _, v := range newest {
		out.Observations = append(out.Observations, v)
	}
	slices.SortFunc(out.Observations, func(a, b Observation) int { return strings.Compare(a.Key, b.Key) })
	return out, nil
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
	if !slices.Equal(current.ResourceKeys, incoming.ResourceKeys) || !slices.Equal(current.CVEs, incoming.CVEs) {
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
	if f.Class != 2002 || f.Metadata.Version != "1.6.0" {
		return Observation{}, ErrUnsupported
	}
	if f.Cloud.Account.UID != s.Account || f.Cloud.Region != s.Region || f.Cloud.Provider != "AWS" || (f.Cloud.Partition != "" && f.Cloud.Partition != s.Partition) {
		return Observation{}, ErrScope
	}
	product, ok := splitARN(f.Metadata.Product.UID, s)
	if !ok || product[2] != "securityhub" || product[3] != s.Region || product[4] != "" {
		return Observation{}, ErrScope
	}
	if product[5] != "productv2/aws/inspector" {
		return Observation{}, ErrUnsupported
	}
	native, ok := scopedARN(f.Finding.UID, s)
	if !ok || native[2] != "inspector2" || !strings.HasPrefix(native[5], "finding/") || len(native[5]) == len("finding/") {
		return Observation{}, ErrScope
	}
	if len(f.Resources) == 0 || len(f.Resources) > maxResources || len(f.Vulnerabilities) == 0 || len(f.Vulnerabilities) > maxVulnerabilities {
		return Observation{}, ErrMalformed
	}
	updated, err := providerClock(f.Finding.Modified, f.Finding.ModifiedDT)
	if err != nil {
		return Observation{}, err
	}

	productKey, nativeKey := hash(f.Metadata.Product.UID), hash(f.Finding.UID)
	o := Observation{Key: hash("security-hub-ocsf-1.6/v1", s.Partition, s.Account, s.Region, productKey, nativeKey),
		Scope: s, ProductKey: productKey, NativeKey: nativeKey, ProviderUpdatedAt: updated,
		Severity:     enum(f.Severity, "UNKNOWN", "INFORMATIONAL", "LOW", "MEDIUM", "HIGH", "CRITICAL", "FATAL"),
		SourceStatus: enum(f.Status, "UNKNOWN", "NEW", "IN_PROGRESS", "SUPPRESSED", "RESOLVED", "ARCHIVED", "DELETED"),
	}
	for _, r := range f.Resources {
		arn, ok := resourceARN(r.UID, r.UIDAlt, r.Type, s)
		if !ok || (r.Region != "" && r.Region != s.Region) || (r.Partition != "" && r.Partition != s.Partition) ||
			(r.Owner.Account.UID != "" && r.Owner.Account.UID != s.Account) {
			return Observation{}, ErrScope
		}
		o.ResourceKeys = append(o.ResourceKeys, hash("security-hub-ocsf-resource/v1", s.Partition, s.Account, s.Region, arn))
	}
	for _, v := range f.Vulnerabilities {
		if v == nil {
			return Observation{}, ErrMalformed
		}
		if v.CVE == nil {
			continue
		}
		if !cveID.MatchString(v.CVE.UID) {
			return Observation{}, ErrMalformed
		}
		o.CVEs = append(o.CVEs, v.CVE.UID)
	}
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
	parts, ok := scopedARN(arn, s)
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

func validScope(s Scope) bool {
	if !accountID.MatchString(s.Account) || !regionCode.MatchString(s.Region) {
		return false
	}
	switch s.Partition {
	case "aws-cn":
		return strings.HasPrefix(s.Region, "cn-")
	case "aws-us-gov":
		return strings.HasPrefix(s.Region, "us-gov-")
	case "aws":
		return !strings.HasPrefix(s.Region, "cn-") && !strings.HasPrefix(s.Region, "us-gov-") && !strings.HasPrefix(s.Region, "us-iso")
	default:
		return false
	}
}

func splitARN(uid string, s Scope) ([]string, bool) {
	if len(uid) > maxUID {
		return nil, false
	}
	// In this restricted format both finding and resource UIDs are printable,
	// non-whitespace ARNs. Unsupported alternate ID forms do not imply scope.
	for _, r := range uid {
		if r <= 32 || r >= 127 {
			return nil, false
		}
	}
	p := strings.SplitN(uid, ":", 6)
	if len(p) != 6 || p[0] != "arn" || p[1] != s.Partition || !arnService.MatchString(p[2]) || p[5] == "" {
		return nil, false
	}
	return p, true
}

func scopedARN(uid string, s Scope) ([]string, bool) {
	p, ok := splitARN(uid, s)
	return p, ok && p[3] == s.Region && p[4] == s.Account
}

func hash(parts ...string) string {
	b, _ := json.Marshal(parts)
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// encoding/json otherwise accepts the last duplicate key, including a
// case-insensitive match to a struct field. Reject ambiguous documents first.
func uniqueJSON(b []byte) bool {
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	if !uniqueValue(d, 0) {
		return false
	}
	_, err := d.Token()
	return err == io.EOF
}

func uniqueValue(d *json.Decoder, depth int) bool {
	if depth > maxDepth {
		return false
	}
	tok, err := d.Token()
	if err != nil {
		return false
	}
	switch tok {
	case json.Delim('{'):
		seen := make(map[string]struct{})
		for d.More() {
			key, err := d.Token()
			name, ok := key.(string)
			if err != nil || !ok {
				return false
			}
			// Unicode simple case folding matches encoding/json's field comparison.
			name = strings.Map(func(r rune) rune {
				for next := unicode.SimpleFold(r); next > r; next = unicode.SimpleFold(r) {
					r = next
				}
				return unicode.SimpleFold(r)
			}, name)
			if _, duplicate := seen[name]; duplicate {
				return false
			}
			seen[name] = struct{}{}
			if !uniqueValue(d, depth+1) {
				return false
			}
		}
		end, err := d.Token()
		return err == nil && end == json.Delim('}')
	case json.Delim('['):
		for d.More() {
			if !uniqueValue(d, depth+1) {
				return false
			}
		}
		end, err := d.Token()
		return err == nil && end == json.Delim(']')
	default:
		return true
	}
}
