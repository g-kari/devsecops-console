package trivyartifact

import (
	"bytes"
	"encoding/json"
	"strings"
)

// UnsupportedReportHint describes a recognized, unsupported report format.
// It is only a diagnostic suffix after the existing importer has rejected
// the report, never a validation, provenance or coverage decision. It does
// not return any source-controlled values.
func UnsupportedReportHint(report []byte) string {
	if len(report) == 0 || len(report) > MaxReportBytes {
		return ""
	}
	fields, ok := objectFields(report)
	if !ok {
		return ""
	}
	trivyFields := [...]string{"SchemaVersion", "ArtifactName", "ArtifactType", "Metadata", "Results"}
	inventoryFields := [...]string{"bomFormat", "specVersion", "spdxVersion"}
	hasTrivy, hasInventory := false, false
	_, hasBOMFormat := fields["bomFormat"]
	for key := range fields {
		// CycloneDX inventory uses lowercase metadata; Trivy uses Metadata.
		// This exception cannot admit a mixed envelope because the other
		// Trivy discriminators still mark it as conflicting.
		for _, exact := range trivyFields {
			if key == "metadata" && hasBOMFormat && exact == "Metadata" {
				continue
			}
			if strings.EqualFold(key, exact) {
				if key != exact {
					return ""
				}
				hasTrivy = true
			}
		}
		for _, exact := range inventoryFields {
			if strings.EqualFold(key, exact) {
				if key != exact {
					return ""
				}
				hasInventory = true
			}
		}
	}
	if hasTrivy && hasInventory {
		return ""
	}
	if hasTrivy {
		var schema int
		var kind string
		if json.Unmarshal(fields["SchemaVersion"], &schema) != nil || schema != ReportSchemaVersion ||
			json.Unmarshal(fields["ArtifactType"], &kind) != nil {
			return ""
		}
		results := bytes.TrimSpace(fields["Results"])
		if len(results) == 0 || results[0] != '[' {
			return ""
		}
		switch kind {
		case "repository":
			return "; Trivy repository reports are unsupported; an explicitly scoped filesystem or container_image report is required"
		case "cyclonedx":
			return "; Trivy reports derived from CycloneDX SBOMs are unsupported by this importer"
		case "spdx":
			return "; Trivy reports derived from SPDX SBOMs are unsupported by this importer"
		}
		return ""
	}
	var format, version string
	if _, ok := fields["spdxVersion"]; ok {
		if _, ok := fields["bomFormat"]; ok {
			return ""
		}
		if _, ok := fields["specVersion"]; ok {
			return ""
		}
		if json.Unmarshal(fields["spdxVersion"], &version) == nil && version == "SPDX-2.3" {
			return "; SPDX inventory is not supported by this importer"
		}
		return ""
	}
	if json.Unmarshal(fields["bomFormat"], &format) == nil && format == "CycloneDX" &&
		json.Unmarshal(fields["specVersion"], &version) == nil && version == "1.6" {
		return "; CycloneDX inventory is not a Trivy vulnerability report; consult the separate import-sbom contract"
	}
	return ""
}
