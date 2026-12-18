// Package trivyingest prepares a verified offline Trivy CI artifact for the
// existing partial-coverage importer without opening a database.
package trivyingest

import (
	"crypto/sha256"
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
	run := model.IngestRun{
		ID:         ciRunID(scope, expected.Identity),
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

func ciRunID(scope string, identity trivyartifact.Identity) string {
	// Use GitHub's trusted run/attempt/artifact identity, not the digest, so
	// different bytes for the same artifact cannot evade the importer's replay
	// conflict check. Scope keeps legitimately separate import destinations
	// separate. As with GitHub's repository routes, owner/name is case-insensitive.
	id := sha256.Sum256([]byte(fmt.Sprintf("devsecops:trivy-ci-ingest:v1\x00%q\x00%q\x00%d\x00%d\x00%d\x00%d",
		scope, strings.ToLower(identity.Repository), identity.WorkflowID, identity.RunID, identity.RunAttempt, identity.ArtifactID)))
	// Match the existing importer contract: canonical UUID, custom version 8,
	// with the RFC variant. This is only an idempotency key, not authentication.
	id[6] = (id[6] & 0x0f) | 0x80
	id[8] = (id[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", id[0:4], id[4:6], id[6:8], id[8:10], id[10:16])
}
