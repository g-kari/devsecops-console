package trivyartifact

import (
	"encoding/hex"
	"encoding/json"
	"time"
)

var expectedFields = [...]string{
	"version", "repository", "commit", "workflow_id", "run_id", "run_attempt",
	"artifact_id", "target", "scanner_version", "report_sha256", "scan_status",
	"export_status", "retrieval_status", "run_started_at", "observed_at",
	"artifact_created_at", "checked_at", "max_age",
}

// ParseExpected decodes a separately trusted offline verification record.
// It cannot authenticate its origin. CheckedAt is the recorded check time,
// so replay does not attest to the freshness of a report at the current time.
func ParseExpected(data []byte) (Expected, error) {
	var record struct {
		Identity
		Version           string `json:"version"`
		ReportSHA256      string `json:"report_sha256"`
		ScanStatus        string `json:"scan_status"`
		ExportStatus      string `json:"export_status"`
		RetrievalStatus   string `json:"retrieval_status"`
		RunStartedAt      string `json:"run_started_at"`
		ObservedAt        string `json:"observed_at"`
		ArtifactCreatedAt string `json:"artifact_created_at"`
		CheckedAt         string `json:"checked_at"`
		MaxAge            string `json:"max_age"`
	}
	if len(data) > MaxManifestBytes || !hasExactFields(data, expectedFields[:]) ||
		json.Unmarshal(data, &record) != nil || record.Version != "trivy-ci-expected-v1" {
		return Expected{}, ErrExpected
	}
	e := Expected{
		Identity:         record.Identity,
		ScanOutcome:      manifestOutcome(record.ScanStatus),
		ExportOutcome:    manifestOutcome(record.ExportStatus),
		RetrievalOutcome: manifestOutcome(record.RetrievalStatus),
	}
	digest, err := hex.DecodeString(record.ReportSHA256)
	if err != nil || len(digest) != len(e.ReportSHA256) {
		return Expected{}, ErrExpected
	}
	copy(e.ReportSHA256[:], digest)
	e.MaxAge, err = time.ParseDuration(record.MaxAge)
	if err != nil {
		return Expected{}, ErrExpected
	}
	var startOK, observationOK, creationOK, checkOK bool
	e.RunStartedAt, startOK = parseUTC(record.RunStartedAt)
	e.ObservedAt, observationOK = parseUTC(record.ObservedAt)
	e.ArtifactCreatedAt, creationOK = parseUTC(record.ArtifactCreatedAt)
	e.CheckedAt, checkOK = parseUTC(record.CheckedAt)
	if !startOK || !observationOK || !creationOK || !checkOK {
		return Expected{}, ErrExpected
	}
	if err := checkExpected(e); err != nil {
		return Expected{}, err
	}
	return e, nil
}
