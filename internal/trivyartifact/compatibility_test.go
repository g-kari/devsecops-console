package trivyartifact

import (
	"strings"
	"testing"
)

func TestUnsupportedReportHintInventoryMetadataAndBounds(t *testing.T) {
	const inventoryHint = "; CycloneDX inventory is not a Trivy vulnerability report; consult the separate import-sbom contract"
	const inventory = `{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"metadata":{"timestamp":"2026-12-08T18:01:00Z"},"components":[]}`
	for _, tc := range []struct {
		name, report, want string
	}{
		{"inventory metadata", inventory, inventoryHint},
		{"noncanonical metadata", strings.Replace(inventory, `"metadata"`, `"Metadata"`, 1), ""},
		{"mixed typed envelope", strings.Replace(inventory, "{", `{"SchemaVersion":2,"ArtifactType":"repository","Results":[],`, 1), ""},
		{"duplicate escaped marker", strings.Replace(inventory, "{", `{"bom\u0046ormat":"CycloneDX",`, 1), ""},
		{"noncanonical marker", strings.Replace(inventory, `"bomFormat"`, `"BOMFORMAT"`, 1), ""},
		{"unknown inventory version", strings.Replace(inventory, `"1.6"`, `"99.0"`, 1), ""},
		{"oversized", inventory + strings.Repeat(" ", MaxReportBytes), ""},
		{"empty", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := UnsupportedReportHint([]byte(tc.report)); got != tc.want {
				t.Errorf("hint = %q, want %q", got, tc.want)
			}
		})
	}
}
