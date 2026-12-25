// Package trivyingest prepares a verified offline Trivy CI artifact for the
// existing partial-coverage importer without opening a database.
package trivyingest

import (
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"github.com/g-kari/dependabot-alert-notice/internal/adapter"
	"github.com/g-kari/dependabot-alert-notice/internal/model"
	"github.com/g-kari/dependabot-alert-notice/internal/store"
	"github.com/g-kari/dependabot-alert-notice/internal/trivyartifact"
)

// Prepare verifies the supplied artifact and prepares a batch for the existing
// importer. The caller must supply separately trusted evidence and a configured
// scope, never one derived from a report path or the sidecar. A successful batch
// always represents partial coverage, including when it contains no findings.
// Prepare does not contact GitHub, authenticate the producer, or persist data.
func Prepare(scope string, expected trivyartifact.Expected, sidecar, report []byte) (model.IngestRun, []model.SecurityFinding, error) {
	if scope == "" || len(scope) > 256 || strings.TrimSpace(scope) != scope {
		return model.IngestRun{}, nil, errors.New("prepare Trivy CI import: explicit configured scope is required")
	}
	verified, err := trivyartifact.Verify(expected, sidecar, report)
	if err != nil {
		return model.IngestRun{}, nil, fmt.Errorf("prepare Trivy CI import: %w", err)
	}

	observed := verified.ObservedAt()
	// Keep only the independently supplied, matched identity. GitHub repository
	// names have the same case-insensitive semantics as the existing run UUID.
	identity := expected.Identity
	identity.Repository = strings.ToLower(identity.Repository)
	run := model.IngestRun{
		ID:         trivyartifact.IngestRunID(scope, identity),
		TrivyCI:    identity,
		Connector:  "trivy",
		Scope:      scope,
		StartedAt:  observed,
		FinishedAt: &observed,
		Result:     model.IngestResultSuccess,
		Coverage:   model.IngestCoveragePartial,
		Cursor:     "sha256:" + hex.EncodeToString(expected.ReportSHA256[:]),
	}
	items, err := adapter.ParseTrivyJSON(verified.Reader(), adapter.TrivyOptions{
		Scope: scope, RunID: run.ID, ObservedAt: observed,
	})
	if err != nil {
		return model.IngestRun{}, nil, fmt.Errorf("normalize verified Trivy CI report: %w", err)
	}
	if err := store.ValidateSecurityImport(run, items); err != nil {
		return model.IngestRun{}, nil, fmt.Errorf("validate verified Trivy CI batch: %w", err)
	}
	return run, items, nil
}
