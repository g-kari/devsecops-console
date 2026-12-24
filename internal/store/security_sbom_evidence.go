package store

import (
	"context"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/adapter"
)

// SBOMReceiptEvidence describes one stored observation, not a verified source,
// deployed artifact or actual vulnerability. DocumentSHA256 is the digest of
// the received document bytes, not the distribution's artifact digest.
type SBOMReceiptEvidence struct {
	RunID          string     `json:"run_id"`
	Status         string     `json:"status"`
	Stale          bool       `json:"stale"`
	ObservedAt     time.Time  `json:"observed_at"`
	GeneratedAt    *time.Time `json:"generated_at,omitempty"`
	SourceVersion  int64      `json:"source_version,omitempty"`
	Source         string     `json:"source,omitempty"`
	Generator      string     `json:"generator,omitempty"`
	SpecVersion    string     `json:"spec_version,omitempty"`
	DocumentSHA256 string     `json:"document_sha256,omitempty"`
}

// SBOMEvidenceTrack distinguishes arrival order, the latest non-stale attempt,
// and effective current evidence. A superseded/ambiguous attempt can leave no
// current receipt. EntryCount denotes inventory components or feed entries,
// depending on the track, never a count of deployed or matched vulnerabilities.
// A nil count means unknown, including partial/failed/missing evidence.
type SBOMEvidenceTrack struct {
	CurrentStatus         string               `json:"current_status"`
	Current               *SBOMReceiptEvidence `json:"current,omitempty"`
	LatestEligibleAttempt *SBOMReceiptEvidence `json:"latest_eligible_attempt,omitempty"`
	LatestArrival         *SBOMReceiptEvidence `json:"latest_arrival,omitempty"`
	EntryCount            *int                 `json:"entry_count"`
}

// SBOMCurrentEvidence is a metadata-only snapshot for one exact distribution.
// Neither source implies coverage of other distributions or deployed versions.
type SBOMCurrentEvidence struct {
	Inventory SBOMEvidenceTrack `json:"inventory"`
	Feed      SBOMEvidenceTrack `json:"feed"`
}

// QuerySBOMCurrentEvidence reuses the importer's effective-revision semantics.
// Both source tracks are derived in one read transaction. It never changes
// observations or findings, and does not return raw documents or component lists.
func (s *Store) QuerySBOMCurrentEvidence(ctx context.Context, target adapter.SBOMTarget) (SBOMCurrentEvidence, error) {
	scope, err := target.Scope()
	if err != nil {
		return SBOMCurrentEvidence{}, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return SBOMCurrentEvidence{}, fmt.Errorf("begin SBOM evidence read: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	inventory, err := readSBOMEvidenceTrack(ctx, tx, target, scope, "sbom")
	if err != nil {
		return SBOMCurrentEvidence{}, fmt.Errorf("read SBOM inventory evidence: %w", err)
	}
	feed, err := readSBOMEvidenceTrack(ctx, tx, target, scope, "feed")
	if err != nil {
		return SBOMCurrentEvidence{}, fmt.Errorf("read SBOM feed evidence: %w", err)
	}
	return SBOMCurrentEvidence{Inventory: inventory, Feed: feed}, nil
}

func readSBOMEvidenceTrack(ctx context.Context, tx *sql.Tx, target adapter.SBOMTarget, scope, kind string) (SBOMEvidenceTrack, error) {
	track := SBOMEvidenceTrack{CurrentStatus: "unknown"}
	latest, err := readSBOM(ctx, tx, "scope=? AND kind=? ORDER BY rowid DESC LIMIT 1", scope, kind)
	if err != nil {
		return SBOMEvidenceTrack{}, err
	}
	if latest.RunID != latest.Update.RunID {
		return SBOMEvidenceTrack{}, errors.New("inconsistent stored SBOM receipt")
	}
	track.LatestArrival, err = sbomEvidenceReceipt(latest.Update, target, scope, kind, latest.Stale)
	if err != nil {
		return SBOMEvidenceTrack{}, err
	}
	attempt, err := latestSBOMAttempt(ctx, tx, scope, kind)
	if err != nil {
		return SBOMEvidenceTrack{}, err
	}
	track.LatestEligibleAttempt, err = sbomEvidenceReceipt(attempt, target, scope, kind, false)
	if err != nil {
		return SBOMEvidenceTrack{}, err
	}
	current, err := latestSBOM(ctx, tx, scope, kind)
	if err != nil {
		return SBOMEvidenceTrack{}, err
	}
	receipt, err := sbomEvidenceReceipt(current, target, scope, kind, false)
	if err != nil {
		return SBOMEvidenceTrack{}, err
	}
	if receipt == nil {
		return track, nil
	}
	// Complete requires explicitly present membership. An inconsistent legacy
	// complete/nil record cannot become proof of an empty list.
	if current.Status == "complete" {
		count := 0
		switch kind {
		case "sbom":
			if current.Components == nil {
				return track, nil
			}
			count = len(current.Components)
		case "feed":
			if current.Advisories == nil {
				return track, nil
			}
			count = len(current.Advisories)
		}
		track.EntryCount = &count
	}
	track.CurrentStatus = current.Status
	track.Current = receipt
	return track, nil
}

func sbomEvidenceReceipt(u adapter.SBOMUpdate, target adapter.SBOMTarget, scope, kind string, stale bool) (*SBOMReceiptEvidence, error) {
	if u.RunID == "" {
		return nil, nil
	}
	if u.Target != target || u.Scope != scope || u.Kind != kind || u.ObservedAt.IsZero() {
		return nil, errors.New("stored SBOM receipt does not match distribution")
	}
	switch u.Status {
	case "complete", "partial", "missing", "failed":
	default:
		return nil, errors.New("inconsistent stored SBOM receipt status")
	}
	if !u.GeneratedAt.IsZero() && u.GeneratedAt.After(u.ObservedAt) {
		return nil, errors.New("inconsistent stored SBOM receipt time")
	}
	if u.Digest != "" {
		bytes, err := hex.DecodeString(u.Digest)
		if err != nil || len(bytes) != 32 || u.Digest != strings.ToLower(u.Digest) {
			return nil, errors.New("inconsistent stored SBOM receipt digest")
		}
	}
	receipt := &SBOMReceiptEvidence{RunID: u.RunID, Status: u.Status, Stale: stale, ObservedAt: u.ObservedAt, SourceVersion: u.Version, Source: u.Source, Generator: u.Generator, SpecVersion: u.SpecVersion}
	if !u.GeneratedAt.IsZero() {
		at := u.GeneratedAt
		receipt.GeneratedAt = &at
	}
	if u.Digest != "" {
		receipt.DocumentSHA256 = "sha256:" + u.Digest
	}
	return receipt, nil
}
