package adapter

import (
	"errors"
	"os"
	"strings"
	"testing"
	"time"
)

func sbomFixture(t *testing.T) (SBOMRequest, string) {
	t.Helper()
	raw, err := os.ReadFile("testdata/sbom.json")
	if err != nil {
		t.Fatal(err)
	}
	return SBOMRequest{
		Target: SBOMTarget{"payments", "007", "sha256:" + strings.Repeat("a", 64)},
		Kind:   "sbom", Status: "complete", ObservedAt: time.Date(2026, 12, 1, 1, 0, 0, 0, time.UTC),
	}, string(raw)
}

func TestSBOMRequiresIndependentExactTarget(t *testing.T) {
	req, body := sbomFixture(t)
	for _, change := range []func(*SBOMTarget){
		func(t *SBOMTarget) { t.Asset = "Payments" },
		func(t *SBOMTarget) { t.Build = "7" },
		func(t *SBOMTarget) { t.Artifact = "sha256:" + strings.Repeat("b", 64) },
		func(t *SBOMTarget) { t.Asset = "" },
		func(t *SBOMTarget) { t.Build = " 007" },
		func(t *SBOMTarget) { t.Artifact = "" },
	} {
		other := req
		change(&other.Target)
		if _, err := ParseSBOMUpdate(other, []byte(body)); !errors.Is(err, ErrSBOMTarget) {
			t.Fatalf("accepted other target %+v or wrong error: %v", other.Target, err)
		}
	}
	got, err := ParseSBOMUpdate(req, []byte(body))
	if err != nil || got.Target != req.Target || got.Version != 1 || got.SpecVersion != "1.6" || got.Generator != "fixture@7.1" ||
		!strings.HasPrefix(got.Source, "urn:uuid:") || got.GeneratedAt.Hour() != 0 || got.ObservedAt.Hour() != 1 ||
		len(got.Digest) != 64 || len(got.Components) != 1 || got.Components[0].CPE == "" || len(got.Advisories) != 1 ||
		got.Advisories[0].PURL != got.Components[0].PURL || got.Advisories[0].Source != "fixture-db" {
		t.Fatalf("lost provenance: %+v %v", got, err)
	}
}

func TestSBOMRejectsAmbiguousIncompleteAndUnsupportedDocuments(t *testing.T) {
	req, body := sbomFixture(t)
	for name, pair := range map[string][2]string{
		"format": {"CycloneDX", "SPDX"}, "spec": {"1.6", "1.5"}, "serial": {"urn:uuid:", "custom:"},
		"version": {`"version": 1`, `"version": 0`}, "future": {"2026-12-01", "2026-12-02"},
		"duplicate key":       {`"name": "payments"`, `"name":"private-value","na\u006de": "payments"`},
		"case":                {`"name": "payments"`, `"NAME": "payments"`},
		"duplicate digest":    {`"hashes": [`, `"hashes": [{"alg":"SHA-256","content":"private-value"},`},
		"missing array":       {`"components": [`, `"elsewhere": [`},
		"duplicate ref":       {`"components": [`, `"components": [{"type":"library","bom-ref":"lib1","name":"other","version":"1","purl":"pkg:npm/other@1"},`},
		"ambiguous package":   {`"components": [`, `"components": [{"type":"library","bom-ref":"other","name":"example","version":"1.0.0","purl":"pkg:npm/example@1.0.0"},`},
		"missing version":     {`"version":"1.0.0"`, `"version":null`},
		"version mismatch":    {"@1.0.0", "@2.0.0"},
		"conflicting CPE":     {"example:1.0.0:", "example:2.0.0:"},
		"nested":              {`"bom-ref":"lib1"`, `"components":[{}],"bom-ref":"lib1"`},
		"unknown affect":      {`"ref":"lib1"`, `"ref":"missing"`},
		"conditional":         {`"ref":"lib1"`, `"ref":"lib1","versions":[{}]`},
		"partial declaration": {`"bomFormat":`, `"compositions":[{"aggregate":"incomplete"}],"bomFormat":`},
	} {
		t.Run(name, func(t *testing.T) {
			bad := strings.Replace(body, pair[0], pair[1], 1)
			if _, err := ParseSBOMUpdate(req, []byte(bad)); err == nil || strings.Contains(err.Error(), "private-value") {
				t.Fatalf("%s must be rejected without echoing input: %v", name, err)
			}
		})
	}
	for _, bad := range []string{"", "null", body + "{}", strings.Repeat(" ", MaxSBOMBytes+1)} {
		if _, err := ParseSBOMUpdate(req, []byte(bad)); err == nil {
			t.Fatal("expected invalid document")
		}
	}
}

func TestSBOMFeedRequiresExplicitVersionedPackagesAndCVE(t *testing.T) {
	req, _ := sbomFixture(t)
	req.Kind = "feed"
	const valid = `{"source":"db","timestamp":"2026-12-01T00:00:00Z","version":1,"entries":[{"purl":"pkg:npm/example@1.0.0","cve":"CVE-2026-1234"}]}`
	got, err := ParseSBOMUpdate(req, []byte(valid))
	if err != nil || len(got.Advisories) != 1 || got.Advisories[0].Source != "db" {
		t.Fatalf("feed=%+v err=%v", got, err)
	}
	for _, bad := range []string{
		strings.Replace(valid, "@1.0.0", "", 1), strings.Replace(valid, "CVE", "cve", 1),
		strings.Replace(valid, `"entries"`, `"ignored"`, 1), strings.Replace(valid, `"version":1`, `"version":0`, 1),
	} {
		if _, err := ParseSBOMUpdate(req, []byte(bad)); err == nil {
			t.Fatal("expected invalid feed")
		}
	}
}
