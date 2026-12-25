package adapter

import (
	"errors"
	"slices"

	"github.com/g-kari/dependabot-alert-notice/internal/awswire"
)

// AWSVersion is the normalized head of a native finding, before expansion
// across assets. It contains only the same safe fields as AWSBatch.
type AWSVersion struct {
	Source, Product, Key string
	Assets               []string
	Evidence             AWSEvidence
}

// Versions groups the per-asset rows produced by one format adapter. The
// provider clock belongs to the native finding, even if its asset set changes.
func (b AWSBatch) Versions() []AWSVersion {
	var versions []AWSVersion
	index := make(map[string]int)
	for _, f := range b.Findings {
		key := f.Observation.SourceFindingID
		i, ok := index[key]
		if !ok {
			i = len(versions)
			index[key] = i
			versions = append(versions, AWSVersion{Source: f.Observation.Source, Product: f.Finding.ToolName, Key: key, Evidence: f.Evidence})
		}
		versions[i].Assets = append(versions[i].Assets, f.Asset.NativeID)
	}
	return versions
}

// Merge compares a new version to the retained head. Equal provider times
// preserve ambiguous Security Hub fields across runs just as within one run.
// The boolean indicates a changed head. Older versions are never projected.
func (v AWSVersion) Merge(old AWSVersion) (AWSVersion, bool, error) {
	if old.Key == "" {
		return v, true, nil
	}
	a, b := old.Evidence, v.Evidence
	if old.Source != v.Source || old.Product != v.Product || old.Key != v.Key || a.Partition != b.Partition ||
		a.ProductKey != b.ProductKey || a.NativeKey != b.NativeKey || a.DetectorKey != b.DetectorKey {
		return AWSVersion{}, false, errors.New("AWS identity conflict")
	}
	if !a.ProviderUpdatedAt.Equal(b.ProviderUpdatedAt) {
		if a.ProviderUpdatedAt.After(b.ProviderUpdatedAt) {
			return old, false, nil
		}
		return v, true, nil
	}
	if !slices.Equal(old.Assets, v.Assets) || !slices.Equal(a.CVEs, b.CVEs) ||
		!a.CreatedAt.Equal(b.CreatedAt) || a.RecordState != b.RecordState ||
		(v.Source == "aws_guardduty" && a.Severity != b.Severity) {
		return AWSVersion{}, false, errors.New("AWS evidence conflict")
	}
	// Only ASFF permits customer edits to Types without advancing UpdatedAt.
	// Keep a tie even when a later delivery repeats just one of its inputs.
	if a.TypeKey != b.TypeKey || a.TypeAmbiguous || b.TypeAmbiguous {
		if v.Source != "aws_securityhub_asff" {
			return AWSVersion{}, false, errors.New("AWS classification conflict")
		}
		b.TypeKey, b.TypeAmbiguous = "", true
	}
	if a.Severity != b.Severity || a.SeverityAmbiguous || b.SeverityAmbiguous {
		b.Severity, b.SeverityAmbiguous = "UNKNOWN", true
	}
	if a.Status != b.Status || a.StatusAmbiguous || b.StatusAmbiguous {
		b.Status, b.StatusAmbiguous = "UNKNOWN", true
	}
	v.Evidence = b
	changed := a.TypeKey != b.TypeKey || a.TypeAmbiguous != b.TypeAmbiguous ||
		a.Severity != b.Severity || a.SeverityAmbiguous != b.SeverityAmbiguous ||
		a.Status != b.Status || a.StatusAmbiguous != b.StatusAmbiguous
	return v, changed, nil
}

// Project expands the reconciled version at commit time. The legacy observation
// uniqueness constraint lacks asset_id, so bind the fingerprint to the asset
// as well as the native evidence without changing SourceFindingID.
func (v AWSVersion) Project(opts AWSOptions) (AWSBatch, error) {
	var batch AWSBatch
	if err := batch.add(opts, v.Source, v.Product, v.Key, v.Assets, v.Evidence); err != nil {
		return AWSBatch{}, err
	}
	for i := range batch.Findings {
		f := &batch.Findings[i]
		f.Observation.Fingerprint = awswire.Hash("aws-observation/v1", f.Observation.Fingerprint, f.Asset.ID)
	}
	return batch, nil
}
