package adapter

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/model"
)

// DistributionAsset preserves the target even for inventories without CVEs.
func (t SBOMTarget) DistributionAsset() (model.Asset, error) {
	id, err := t.Scope()
	if err != nil {
		return model.Asset{}, err
	}
	native, err := json.Marshal(t)
	if err != nil {
		return model.Asset{}, fmt.Errorf("encode SBOM distribution: %w", err)
	}
	return model.Asset{ID: id, Type: "distribution", Provider: "cyclonedx", Account: t.Asset, NativeID: string(native)}, nil
}

// SBOMCandidates projects only positive evidence from validated, current inputs.
// A feed update cannot create another observation of an embedded advisory.
func SBOMCandidates(update, peer SBOMUpdate) ([]model.SecurityFinding, error) {
	if update.Status != "complete" {
		return nil, nil
	}
	doc, feed := update, peer
	if update.Kind == "feed" {
		doc, feed = peer, update
	}
	if doc.Status != "complete" {
		return nil, nil
	}
	if feed.Status == "complete" && (doc.Target != feed.Target || doc.Scope != feed.Scope || doc.Kind != "sbom" || feed.Kind != "feed") {
		return nil, ErrSBOMTarget
	}
	asset, err := doc.Target.DistributionAsset()
	if err != nil {
		return nil, err
	}
	if doc.Scope != asset.ID || doc.Kind != "sbom" {
		return nil, ErrSBOMTarget
	}
	byPackage := make(map[string]SBOMComponent, len(doc.Components))
	for _, c := range doc.Components {
		byPackage[c.PURL] = c
	}
	var out []model.SecurityFinding
	add := func(source string, a SBOMAdvisory, at time.Time, feedDigest string) error {
		c, ok := byPackage[a.PURL]
		if !ok {
			return nil
		}
		key, err := json.Marshal([4]string{asset.ID, a.Source, a.PURL, a.CVE})
		if err != nil {
			return fmt.Errorf("encode SBOM advisory identity: %w", err)
		}
		id := stableSecurityID("finding", source, string(key))
		digest := sha256.Sum256([]byte(source + "\x00" + string(key) + "\x00" + doc.Digest + "\x00" + feedDigest))
		fingerprint := hex.EncodeToString(digest[:])
		ecosystem, _, _ := strings.Cut(strings.TrimPrefix(c.PURL, "pkg:"), "/")
		out = append(out, model.SecurityFinding{
			Asset: asset,
			Finding: model.Finding{
				ID: id, AssetID: asset.ID, Category: "vulnerability", CanonicalKey: a.CVE,
				Title: "SBOM 照合候補（配備・影響未確認） " + a.CVE, VulnerabilityID: a.CVE,
				PackageName: c.Name, PackageEcosystem: ecosystem, InstalledVersion: c.Version, Severity: "unknown",
				TriageStatus: model.TriageStatusNew, SourceStatus: model.SourceStatusActive, FirstSeen: at, LastSeen: at,
			},
			Observation: model.Observation{
				ID: stableSecurityID("observation", id, update.RunID), Source: source, Account: asset.Account,
				SourceFindingID: string(key), FindingID: id, IngestRunID: update.RunID,
				ObservedAt: at, Fingerprint: fingerprint,
			},
		})
		return nil
	}
	if update.Kind == "sbom" {
		for _, a := range doc.Advisories {
			if err := add("cyclonedx", a, doc.ObservedAt, ""); err != nil {
				return nil, err
			}
		}
	}
	if feed.Status == "complete" {
		at := doc.ObservedAt
		if feed.ObservedAt.After(at) {
			at = feed.ObservedAt
		}
		for _, a := range feed.Advisories {
			if err := add("sbom_feed", a, at, feed.Digest); err != nil {
				return nil, err
			}
		}
	}
	return out, nil
}
