package adapter

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/g-kari/dependabot-alert-notice/internal/threat"
)

// MaxSBOMBytes bounds one uncompressed offline observation.
const MaxSBOMBytes = 2 << 20

const maxSBOMItems = 4096

// ErrSBOMTarget means that the distribution cannot be linked to the expected asset.
var ErrSBOMTarget = errors.New("invalid or mismatched SBOM distribution")

var (
	sbomArtifact = regexp.MustCompile("^sha256:[0-9a-f]{64}$")
	sbomSerial   = regexp.MustCompile("^urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
	// Deliberately small exact-match subset. No version ranges, qualifiers,
	// encoding aliases, case folding or fallback to the component name.
	sbomPackage = regexp.MustCompile(`^pkg:[a-z][a-z0-9.+-]*/(?:[A-Za-z0-9_][A-Za-z0-9_.-]*/)*([A-Za-z0-9_][A-Za-z0-9_.-]*)@([A-Za-z0-9][A-Za-z0-9_.+-]*)$`)
)

// SBOMTarget is supplied independently of the document. Build is opaque.
type SBOMTarget struct {
	Asset    string `json:"asset"`
	Build    string `json:"build"`
	Artifact string `json:"artifact"`
}

func sbomLabel(v string) bool {
	return v != "" && len(v) <= 128 && utf8.ValidString(v) && strings.TrimSpace(v) == v &&
		!strings.ContainsFunc(v, func(r rune) bool { return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == utf8.RuneError })
}

// Scope returns a distribution-specific ID for storage and common findings.
func (t SBOMTarget) Scope() (string, error) {
	if !sbomLabel(t.Asset) || !sbomLabel(t.Build) || !sbomArtifact.MatchString(t.Artifact) {
		return "", ErrSBOMTarget
	}
	return stableSecurityID("asset", "cyclonedx", t.Asset, t.Build, t.Artifact), nil
}

// SBOMRequest identifies one attempt. Its trusted clock is independent of the producer.
type SBOMRequest struct {
	Target     SBOMTarget `json:"target"`
	Kind       string     `json:"kind"`
	Status     string     `json:"status"`
	ObservedAt time.Time  `json:"observed_at"`
}

// SBOMComponent preserves document-local evidence alongside a versioned package URL.
type SBOMComponent struct {
	Type    string `json:"type"`
	Ref     string `json:"bom-ref"`
	Name    string `json:"name"`
	Version string `json:"version"`
	PURL    string `json:"purl"`
	CPE     string `json:"cpe,omitempty"`
}

// SBOMAdvisory is an exact package candidate, never proof of deployed impact.
type SBOMAdvisory struct {
	Source string `json:"source"`
	PURL   string `json:"purl"`
	CVE    string `json:"cve"`
}

// SBOMUpdate retains the selected source fields and a digest of the original bytes.
// A complete inventory may be explicitly empty. Missing data is never an empty list.
type SBOMUpdate struct {
	SBOMRequest
	RunID       string          `json:"run_id"`
	Scope       string          `json:"scope"`
	Digest      string          `json:"digest"`
	Source      string          `json:"source"`
	Version     int64           `json:"version"`
	GeneratedAt time.Time       `json:"generated_at"`
	SpecVersion string          `json:"spec_version"`
	Generator   string          `json:"generator"`
	Components  []SBOMComponent `json:"components"`
	Advisories  []SBOMAdvisory  `json:"advisories"`
}

type cycloneDX struct {
	Schema      string `json:"$schema"`
	Format      string `json:"bomFormat"`
	SpecVersion string `json:"specVersion"`
	Serial      string `json:"serialNumber"`
	Version     int64  `json:"version"`
	Metadata    struct {
		Timestamp time.Time `json:"timestamp"`
		Tools     struct {
			Components []struct {
				Type    string `json:"type"`
				Name    string `json:"name"`
				Version string `json:"version"`
			} `json:"components"`
		} `json:"tools"`
		Component struct {
			Type    string `json:"type"`
			Name    string `json:"name"`
			Version string `json:"version"`
			Hashes  []struct {
				Algorithm string `json:"alg"`
				Content   string `json:"content"`
			} `json:"hashes"`
		} `json:"component"`
	} `json:"metadata"`
	Components      []SBOMComponent `json:"components"`
	Vulnerabilities jsontext.Value  `json:"vulnerabilities"`
}

type cycloneVulnerability struct {
	ID     string `json:"id"`
	Source struct {
		Name string `json:"name"`
	} `json:"source"`
	Affects []struct {
		Ref string `json:"ref"`
	} `json:"affects"`
}

func validSBOMTime(at time.Time) bool {
	return !at.IsZero() && at.Year() >= 1 && at.Year() <= 9999
}

// ParseSBOMUpdate validates a bounded CycloneDX 1.6 document or synthetic feed.
// Reject unknown members (including unsupported nested inventories and VEX),
// duplicate keys, invalid Unicode and trailing documents without echoing input.
func ParseSBOMUpdate(req SBOMRequest, raw []byte) (SBOMUpdate, error) {
	scope, err := req.Target.Scope()
	if err != nil {
		return SBOMUpdate{}, err
	}
	req.ObservedAt = req.ObservedAt.UTC()
	if !validSBOMTime(req.ObservedAt) || (req.Kind != "sbom" && req.Kind != "feed") || len(raw) > MaxSBOMBytes {
		return SBOMUpdate{}, errors.New("invalid SBOM observation metadata or size")
	}
	u := SBOMUpdate{SBOMRequest: req, Scope: scope, RunID: stableSecurityID("cyclonedx-run", scope, req.Kind, req.ObservedAt.Format(time.RFC3339Nano))}
	switch req.Status {
	case "missing", "failed":
		if len(raw) != 0 {
			return SBOMUpdate{}, errors.New("unexpected report on missing or failed observation")
		}
		return u, nil
	case "complete", "partial":
	default:
		return SBOMUpdate{}, errors.New("invalid SBOM collection status")
	}
	if req.Kind == "sbom" {
		err = u.parseDocument(raw)
	} else {
		err = u.parseFeed(raw)
	}
	if err != nil {
		return SBOMUpdate{}, err
	}
	if u.Version <= 0 || !validSBOMTime(u.GeneratedAt) || u.GeneratedAt.After(req.ObservedAt) {
		return SBOMUpdate{}, errors.New("invalid SBOM source version or generation time")
	}
	seen := make(map[SBOMAdvisory]bool)
	for _, a := range u.Advisories {
		ids, err := threat.NormalizeOfflineCVEs([]string{a.CVE})
		if err != nil || ids[0] != a.CVE || !sbomLabel(a.Source) || len(a.PURL) > 512 || !sbomPackage.MatchString(a.PURL) || seen[a] {
			return SBOMUpdate{}, errors.New("invalid or ambiguous SBOM advisory")
		}
		seen[a] = true
	}
	h := sha256.Sum256(raw)
	u.Digest = hex.EncodeToString(h[:])
	return u, nil
}

func (u *SBOMUpdate) parseDocument(raw []byte) error {
	var doc cycloneDX
	if err := json.Unmarshal(raw, &doc, json.RejectUnknownMembers(true)); err != nil || doc.Format != "CycloneDX" || doc.SpecVersion != "1.6" ||
		!sbomSerial.MatchString(doc.Serial) || doc.Components == nil || len(doc.Components) > maxSBOMItems {
		return errors.New("invalid or unsupported CycloneDX inventory")
	}
	root := doc.Metadata.Component
	if (root.Type != "application" && root.Type != "container") || root.Name != u.Target.Asset || root.Version != u.Target.Build ||
		len(root.Hashes) != 1 || root.Hashes[0].Algorithm != "SHA-256" || "sha256:"+root.Hashes[0].Content != u.Target.Artifact {
		return ErrSBOMTarget
	}
	tools := doc.Metadata.Tools.Components
	if len(tools) != 1 || tools[0].Type != "application" || !sbomLabel(tools[0].Name) || !sbomLabel(tools[0].Version) {
		return errors.New("invalid CycloneDX generator")
	}
	u.Source, u.Version, u.SpecVersion = doc.Serial, doc.Version, doc.SpecVersion
	u.GeneratedAt = doc.Metadata.Timestamp.UTC()
	u.Generator = tools[0].Name + "@" + tools[0].Version
	refs := make(map[string]string)
	packages := make(map[string]bool)
	for i, c := range doc.Components {
		match := sbomPackage.FindStringSubmatch(c.PURL)
		if (c.Type != "library" && c.Type != "application") || !sbomLabel(c.Ref) || refs[c.Ref] != "" || len(c.PURL) > 512 ||
			match == nil || match[1] != c.Name || match[2] != c.Version || packages[c.PURL] ||
			(c.CPE != "" && !consistentCPE(c)) {
			return fmt.Errorf("invalid or ambiguous CycloneDX component %d", i)
		}
		refs[c.Ref], packages[c.PURL] = c.PURL, true
	}
	u.Components = doc.Components
	if doc.Vulnerabilities == nil {
		return nil
	}
	var vulnerabilities []cycloneVulnerability
	if err := json.Unmarshal(doc.Vulnerabilities, &vulnerabilities, json.RejectUnknownMembers(true)); err != nil || vulnerabilities == nil {
		return errors.New("invalid CycloneDX vulnerabilities")
	}
	u.Advisories = make([]SBOMAdvisory, 0, len(vulnerabilities))
	for _, v := range vulnerabilities {
		if len(v.Affects) == 0 || len(u.Advisories)+len(v.Affects) > maxSBOMItems {
			return errors.New("invalid CycloneDX affected component count")
		}
		for _, a := range v.Affects {
			u.Advisories = append(u.Advisories, SBOMAdvisory{v.Source.Name, refs[a.Ref], v.ID})
		}
	}
	return nil
}

// Only unescaped, exact application CPEs are supported as secondary evidence.
// A CPE cannot fill missing purl fields or contradict the selected version.
func consistentCPE(c SBOMComponent) bool {
	if !sbomLabel(c.CPE) || strings.Contains(c.CPE, `\`) {
		return false
	}
	parts := strings.Split(c.CPE, ":")
	return len(parts) == 13 && parts[0] == "cpe" && parts[1] == "2.3" && parts[2] == "a" &&
		parts[3] != "" && parts[4] == c.Name && parts[5] == c.Version
}

func (u *SBOMUpdate) parseFeed(raw []byte) error {
	var feed struct {
		Source    string    `json:"source"`
		Timestamp time.Time `json:"timestamp"`
		Version   int64     `json:"version"`
		Entries   []struct {
			PURL string `json:"purl"`
			CVE  string `json:"cve"`
		} `json:"entries"`
	}
	if err := json.Unmarshal(raw, &feed, json.RejectUnknownMembers(true)); err != nil || !sbomLabel(feed.Source) ||
		feed.Entries == nil || len(feed.Entries) > maxSBOMItems {
		return errors.New("invalid SBOM advisory feed")
	}
	u.Source, u.Version, u.GeneratedAt = feed.Source, feed.Version, feed.Timestamp.UTC()
	u.Advisories = make([]SBOMAdvisory, 0, len(feed.Entries))
	for _, e := range feed.Entries {
		u.Advisories = append(u.Advisories, SBOMAdvisory{feed.Source, e.PURL, e.CVE})
	}
	return nil
}
