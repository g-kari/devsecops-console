// Package awswire shares offline AWS identity and bounded JSON handling.
// Each format defines its own wire fields, source clock and conflict rules.
package awswire

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"regexp"
	"slices"
	"strings"
)

const maxUID = 1024

var (
	accountID  = regexp.MustCompile(`^[0-9]{12}$`)
	regionCode = regexp.MustCompile(`^[a-z]{2}(?:-[a-z0-9]+)+-[0-9]+$`)
	arnService = regexp.MustCompile(`^[a-z0-9-]+$`)

	guardID          = regexp.MustCompile(`^[a-f0-9]{32}$`)
	cveID            = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,12}$`)
	inspectorFinding = regexp.MustCompile(`^finding/[a-zA-Z0-9_-]+$`)
)

// Scope is a trusted account, partition and source region supplied independently of a page.
type Scope struct{ Partition, Account, Region string }

// Valid checks supported partition and source region combinations.
func (s Scope) Valid() bool {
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

// SplitARN checks the partition, service and printable resource syntax.
func (s Scope) SplitARN(uid string) ([]string, bool) {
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

// RegionalARN requires an explicit account and region. Global resources need a separate contract.
func (s Scope) RegionalARN(uid string) ([]string, bool) {
	p, ok := s.SplitARN(uid)
	return p, ok && p[3] == s.Region && p[4] == s.Account
}

// RegionalResource checks the service and resource path against the supplied
// type. Translate ASFF names to the same types validated for OCSF.
func (s Scope) RegionalResource(uid, kind string) bool {
	p, ok := s.RegionalARN(uid)
	if !ok {
		return false
	}
	switch kind {
	case "AwsEc2Instance":
		kind = "AWS::EC2::Instance"
	case "AwsEc2Volume":
		kind = "AWS::EC2::Volume"
	case "AwsEc2NetworkInterface":
		kind = "AWS::EC2::NetworkInterface"
	case "AwsLambdaFunction":
		kind = "AWS::Lambda::Function"
	}
	_, ok = ResourceID(kind, p[2], p[5])
	return ok
}

// InspectorFinding checks an Inspector v2 finding ARN in the approved scope.
func (s Scope) InspectorFinding(uid string) bool {
	p, ok := s.RegionalARN(uid)
	return ok && p[2] == "inspector2" && inspectorFinding.MatchString(p[5])
}

// ValidCVE checks the supported CVE identifier syntax without a lookup.
func ValidCVE(id string) bool { return cveID.MatchString(id) }

// Hash separates tuple members using JSON before digesting sensitive identifiers.
func Hash(parts ...string) string {
	b, _ := json.Marshal(parts)
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// ValidGuardDutyID checks the supported 32-hex-digit detector and finding IDs.
func ValidGuardDutyID(id string) bool { return guardID.MatchString(id) }

// GuardDutyIDs extracts only the detector and finding segments of a scoped GuardDuty ARN.
func (s Scope) GuardDutyIDs(arn string) (detector, id string, ok bool) {
	parts, ok := s.RegionalARN(arn)
	if !ok || parts[2] != "guardduty" {
		return "", "", false
	}
	path := strings.Split(parts[5], "/")
	if len(path) != 4 || path[0] != "detector" || path[2] != "finding" || !guardID.MatchString(path[1]) || !guardID.MatchString(path[3]) {
		return "", "", false
	}
	return path[1], path[3], true
}

// DetectorKey scopes a GuardDuty detector independently of finding and delivery format.
func (s Scope) DetectorKey(id string) string {
	return Hash("guardduty-detector/v1", s.Partition, s.Account, s.Region, id)
}

// AssetKey identifies the same regional ARN across delivery paths.
func (s Scope) AssetKey(arn string) string {
	return Hash("aws-asset/v1", s.Partition, s.Account, s.Region, arn)
}

// TypeKey retains the identity of a source classification without exposing free text.
func TypeKey(types []string) string {
	if len(types) == 0 {
		return ""
	}
	slices.Sort(types)
	return Hash(slices.Compact(types)...)
}
