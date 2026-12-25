// Package trivyartifact checks an offline, versioned CI handoff before Trivy
// normalization. It neither authenticates a producer nor imports findings.
package trivyartifact

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/g-kari/dependabot-alert-notice/internal/model"
)

const (
	// ManifestVersion is the supported CI handoff format.
	ManifestVersion = "trivy-ci-report-v1"
	// Source is the supported CI producer type.
	Source = "github-actions-trivy"
	// ReportSchemaVersion is the supported Trivy JSON schema.
	ReportSchemaVersion = 2
	// MaxManifestBytes is the maximum size of the uncompressed sidecar.
	MaxManifestBytes = 8 << 10
	// MaxReportBytes matches the existing offline Trivy importer input limit.
	MaxReportBytes = 10 << 20
)

// Outcome records an independently established result of a source stage.
type Outcome uint8

const (
	// OutcomeUnknown is the zero value and never authorizes import.
	OutcomeUnknown Outcome = iota
	// OutcomeSuccess means success has been independently established.
	OutcomeSuccess
	// OutcomeFailed means the stage is known to have failed.
	OutcomeFailed
	// OutcomePermissionDenied means access to the stage or evidence was denied.
	OutcomePermissionDenied
)

var (
	// ErrExpected means the caller did not provide valid trusted input.
	ErrExpected = errors.New("invalid trusted expectation")
	// ErrSource means a source stage is not positively verified as successful.
	ErrSource = errors.New("source stage did not succeed")
	// ErrManifest means the sidecar is absent, malformed, or unsupported.
	ErrManifest = errors.New("invalid manifest")
	// ErrMismatch means identity or digest does not match trusted input.
	ErrMismatch = errors.New("trusted evidence mismatch")
	// ErrStale means the independently verified run is older than allowed.
	ErrStale = errors.New("trusted run is stale")
	// ErrReport means the report is missing, malformed, or unsupported.
	ErrReport = errors.New("invalid Trivy report envelope")
)

// Identity identifies one CI artifact and the scan intended to produce it.
// Target is a configured opaque label, not a path, URL, or report ArtifactName.
type Identity = model.TrivyCIProvenance

// IngestRunID returns the existing scoped UUIDv8 idempotency key. The receipt
// binds target, commit, scanner version and report digest separately so that
// changing any of them under the same artifact ID produces a conflict.
func IngestRunID(scope string, identity Identity) string {
	id := sha256.Sum256([]byte(fmt.Sprintf("devsecops:trivy-ci-ingest:v1\x00%q\x00%q\x00%d\x00%d\x00%d\x00%d",
		scope, strings.ToLower(identity.Repository), identity.WorkflowID, identity.RunID, identity.RunAttempt, identity.ArtifactID)))
	id[6] = (id[6] & 0x0f) | 0x80
	id[8] = (id[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", id[0:4], id[4:6], id[6:8], id[8:10], id[10:16])
}

// Expected must come from an independently authenticated source and trusted
// configuration, not from the sidecar or report. ReportSHA256 is the digest of
// exact uncompressed report bytes, not GitHub's enclosing artifact digest.
// RunStartedAt and ArtifactCreatedAt are trusted bounds for exporter times.
// ObservedAt is an independently verified scan observation in time.UTC;
// it must not be taken from the sidecar. CheckedAt and MaxAge come from the caller.
type Expected struct {
	Identity
	ReportSHA256      [sha256.Size]byte
	ScanOutcome       Outcome
	ExportOutcome     Outcome
	RetrievalOutcome  Outcome
	RunStartedAt      time.Time
	ObservedAt        time.Time
	ArtifactCreatedAt time.Time
	CheckedAt         time.Time
	MaxAge            time.Duration
}

type manifest struct {
	Identity
	Version      string `json:"version"`
	Source       string `json:"source"`
	ReportSchema int    `json:"report_schema"`
	ScanStatus   string `json:"scan_status"`
	ExportStatus string `json:"export_status"`
	ReportSHA256 string `json:"report_sha256"`
	ObservedAt   string `json:"observed_at"`
	ExportedAt   string `json:"exported_at"`
}

// VerifiedReport is a checked report snapshot. It is not a coverage or
// no-findings claim. Use the existing importer with separately trusted scope.
type VerifiedReport struct {
	body       []byte
	observedAt time.Time
}

// Reader reads the exact report bytes checked by Verify.
func (r *VerifiedReport) Reader() io.Reader { return bytes.NewReader(r.body) }

// ObservedAt returns the independently supplied UTC scan observation time.
func (r *VerifiedReport) ObservedAt() time.Time { return r.observedAt }

// Verify validates the bounded manifest and report byte slices. It does not
// fetch artifacts, authenticate callers, execute scanners, or persist data.
// Repeated calls with identical inputs and CheckedAt give identical results.
func Verify(expected Expected, sidecar, report []byte) (*VerifiedReport, error) {
	if err := checkExpected(expected); err != nil {
		return nil, fmt.Errorf("verify Trivy artifact: %w", err)
	}
	m, err := readManifest(sidecar)
	if err != nil {
		return nil, fmt.Errorf("verify Trivy artifact: %w", err)
	}
	if err := checkSource("manifest scan", manifestOutcome(m.ScanStatus)); err != nil {
		return nil, fmt.Errorf("verify Trivy artifact: %w", err)
	}
	if err := checkSource("manifest export", manifestOutcome(m.ExportStatus)); err != nil {
		return nil, fmt.Errorf("verify Trivy artifact: %w", err)
	}
	if m.Identity != expected.Identity || m.ReportSHA256 != hex.EncodeToString(expected.ReportSHA256[:]) {
		return nil, fmt.Errorf("verify Trivy artifact: %w: manifest identity or report digest", ErrMismatch)
	}

	observed, okObserved := parseUTC(m.ObservedAt)
	exported, okExported := parseUTC(m.ExportedAt)
	if !okObserved || !okExported || observed.Before(expected.RunStartedAt) || observed.After(exported) || exported.After(expected.ArtifactCreatedAt) {
		return nil, fmt.Errorf("verify Trivy artifact: %w: observation/export times must be explicit UTC within trusted run bounds", ErrManifest)
	}
	if !observed.Equal(expected.ObservedAt) {
		return nil, fmt.Errorf("verify Trivy artifact: %w: manifest observation time", ErrMismatch)
	}

	if len(report) == 0 || len(report) > MaxReportBytes {
		return nil, fmt.Errorf("verify Trivy artifact: %w: report bytes absent or too large", ErrReport)
	}
	body := bytes.Clone(report)
	if sha256.Sum256(body) != expected.ReportSHA256 {
		return nil, fmt.Errorf("verify Trivy artifact: %w: altered report bytes", ErrMismatch)
	}
	if err := checkReport(body); err != nil {
		return nil, fmt.Errorf("verify Trivy artifact: %w", err)
	}
	return &VerifiedReport{body: body, observedAt: expected.ObservedAt}, nil
}

var (
	repositoryRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9_.-]{1,100}$`)
	commitRE     = regexp.MustCompile(`^[0-9a-f]{40}$`)
	targetRE     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$`)
	versionRE    = regexp.MustCompile(`^v?[0-9]{1,8}\.[0-9]{1,8}\.[0-9]{1,8}$`)
	utcRE        = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,9})?Z$`)
)

// ValidIdentity checks the bounded v1 fields shared by verification and storage.
func ValidIdentity(id Identity) bool {
	_, repo, _ := strings.Cut(id.Repository, "/")
	return repositoryRE.MatchString(id.Repository) && repo != "." && repo != ".." &&
		commitRE.MatchString(id.Commit) && id.Commit != strings.Repeat("0", 40) &&
		id.WorkflowID > 0 && id.RunID > 0 && id.RunAttempt > 0 && id.ArtifactID > 0 &&
		targetRE.MatchString(id.Target) && versionRE.MatchString(id.ScannerVersion)
}

func checkExpected(e Expected) error {
	// Check stage outcome before requiring evidence that a denied/failed
	// acquisition may not have been able to supply.
	if err := checkSource("scan", e.ScanOutcome); err != nil {
		return err
	}
	if err := checkSource("export", e.ExportOutcome); err != nil {
		return err
	}
	if err := checkSource("retrieval", e.RetrievalOutcome); err != nil {
		return err
	}
	if !ValidIdentity(e.Identity) || e.ReportSHA256 == ([sha256.Size]byte{}) {
		return fmt.Errorf("%w: complete CI identity and report digest are required", ErrExpected)
	}
	if e.RunStartedAt.IsZero() || e.ObservedAt.IsZero() || e.ArtifactCreatedAt.IsZero() || e.CheckedAt.IsZero() ||
		e.ObservedAt.Location() != time.UTC || e.ObservedAt.Year() < 1 || e.ObservedAt.Year() > 9999 ||
		e.MaxAge <= 0 || e.RunStartedAt.After(e.ObservedAt) || e.ObservedAt.After(e.ArtifactCreatedAt) ||
		e.ArtifactCreatedAt.After(e.CheckedAt) {
		return fmt.Errorf("%w: ordered trusted timestamps, a UTC observation and a positive age limit are required", ErrExpected)
	}
	// Anchor the window to a trusted timestamp. Altering the sidecar's
	// observation time cannot make an expired run fresh.
	if e.CheckedAt.Sub(e.RunStartedAt) > e.MaxAge {
		return ErrStale
	}
	return nil
}

func checkSource(stage string, outcome Outcome) error {
	var reason string
	switch outcome {
	case OutcomeSuccess:
		return nil
	case OutcomeFailed:
		reason = "failed"
	case OutcomePermissionDenied:
		reason = "permission denied"
	default:
		reason = "unverified"
	}
	return fmt.Errorf("%w: %s: %s", ErrSource, stage, reason)
}

func manifestOutcome(status string) Outcome {
	switch status {
	case "success":
		return OutcomeSuccess
	case "failed":
		return OutcomeFailed
	case "permission_denied":
		return OutcomePermissionDenied
	default:
		return OutcomeUnknown
	}
}

func parseUTC(value string) (time.Time, bool) {
	if !utcRE.MatchString(value) {
		return time.Time{}, false
	}
	at, err := time.Parse(time.RFC3339Nano, value)
	return at, err == nil && !at.IsZero() && at.Year() >= 1
}

var manifestFields = [...]string{
	"version", "source", "repository", "commit", "workflow_id", "run_id",
	"run_attempt", "artifact_id", "target", "scanner_version", "report_schema",
	"scan_status", "export_status", "report_sha256", "observed_at", "exported_at",
}

func readManifest(sidecar []byte) (manifest, error) {
	var m manifest
	if len(sidecar) == 0 || len(sidecar) > MaxManifestBytes {
		return m, fmt.Errorf("%w: sidecar bytes absent or too large", ErrManifest)
	}
	if !hasExactFields(sidecar, manifestFields[:]) {
		return m, fmt.Errorf("%w: exactly the v1 fields are required", ErrManifest)
	}
	if err := json.Unmarshal(sidecar, &m); err != nil || m.Version != ManifestVersion ||
		m.Source != Source || m.ReportSchema != ReportSchemaVersion {
		return m, fmt.Errorf("%w: unsupported source, format or report schema", ErrManifest)
	}
	return m, nil
}

func hasExactFields(data []byte, names []string) bool {
	fields, ok := objectFields(data)
	if !ok || len(fields) != len(names) {
		return false
	}
	for _, key := range names {
		if _, present := fields[key]; !present {
			return false
		}
	}
	return true
}

func checkReport(body []byte) error {
	fields, ok := objectFields(body)
	if !ok {
		return fmt.Errorf("%w: expected exactly one JSON object with unique keys", ErrReport)
	}
	// The importer uses Go JSON's case-insensitive matching for these
	// fields. Reject aliases here so it cannot interpret a different value.
	for key := range fields {
		for _, exact := range [...]string{"SchemaVersion", "ArtifactName", "ArtifactType", "Metadata", "Results"} {
			if key != exact && strings.EqualFold(key, exact) {
				return fmt.Errorf("%w: noncanonical envelope field", ErrReport)
			}
		}
	}
	var schema int
	var artifactType string
	if err := json.Unmarshal(fields["SchemaVersion"], &schema); err != nil || schema != ReportSchemaVersion {
		return fmt.Errorf("%w: unsupported report schema", ErrReport)
	}
	if err := json.Unmarshal(fields["ArtifactType"], &artifactType); err != nil ||
		(artifactType != "filesystem" && artifactType != "container_image") {
		return fmt.Errorf("%w: unsupported artifact type", ErrReport)
	}
	results := bytes.TrimSpace(fields["Results"])
	if len(results) == 0 || results[0] != '[' {
		return fmt.Errorf("%w: an explicit Results array is required", ErrReport)
	}
	return nil
}

// objectFields rejects duplicate names (including names that differ only in
// JSON escaping), non-object documents, and trailing input. Decoder errors
// and field names can contain source material and are not returned.
func objectFields(data []byte) (map[string]json.RawMessage, bool) {
	if !utf8.Valid(data) {
		return nil, false
	}
	d := json.NewDecoder(bytes.NewReader(data))
	if tok, err := d.Token(); err != nil || tok != json.Delim('{') {
		return nil, false
	}
	fields := make(map[string]json.RawMessage)
	const maxTopLevelFields = 64
	for d.More() {
		if len(fields) == maxTopLevelFields {
			return nil, false
		}
		tok, err := d.Token()
		key, ok := tok.(string)
		if err != nil || !ok {
			return nil, false
		}
		if _, exists := fields[key]; exists {
			return nil, false
		}
		var value json.RawMessage
		if err := d.Decode(&value); err != nil {
			return nil, false
		}
		fields[key] = value
	}
	if tok, err := d.Token(); err != nil || tok != json.Delim('}') {
		return nil, false
	}
	if _, err := d.Token(); !errors.Is(err, io.EOF) {
		return nil, false
	}
	return fields, true
}
