package trivyartifact

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"
	"time"
)

const (
	emptyFixture    = `{"SchemaVersion":2,"ArtifactType":"filesystem","ArtifactName":"synthetic","Results":[]}`
	findingsFixture = `{"SchemaVersion":2,"ArtifactType":"filesystem","ArtifactName":"synthetic","Results":[{"Target":"synthetic","Class":"os-pkgs","Type":"alpine","Vulnerabilities":[{"VulnerabilityID":"TEST-FINDING","PkgName":"fixture","InstalledVersion":"1.0","Severity":"HIGH"}]}]}`
)

func fixture(report []byte) (Expected, manifest) {
	start := time.Date(2026, 12, 8, 18, 0, 0, 0, time.UTC)
	e := Expected{
		Identity: Identity{
			Repository: "fixture/console", Commit: strings.Repeat("ab", 20),
			WorkflowID: 51, RunID: 62, RunAttempt: 2, ArtifactID: 73,
			Target: "linux-amd64", ScannerVersion: "v0.68.1",
		},
		ReportSHA256: sha256.Sum256(report),
		ScanOutcome:  OutcomeSuccess, ExportOutcome: OutcomeSuccess, RetrievalOutcome: OutcomeSuccess,
		RunStartedAt: start, ObservedAt: start.Add(time.Minute), ArtifactCreatedAt: start.Add(3 * time.Minute),
		CheckedAt: start.Add(4 * time.Minute), MaxAge: time.Hour,
	}
	m := manifest{
		Identity: e.Identity, Version: ManifestVersion, Source: Source, ReportSchema: ReportSchemaVersion,
		ScanStatus: "success", ExportStatus: "success", ReportSHA256: hex.EncodeToString(e.ReportSHA256[:]),
		ObservedAt: "2026-12-08T18:01:00Z", ExportedAt: "2026-12-08T18:02:00Z",
	}
	return e, m
}

func encode(t *testing.T, m manifest) []byte {
	t.Helper()
	data, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func requireError(t *testing.T, e Expected, sidecar, body []byte, want error) string {
	t.Helper()
	got, err := Verify(e, sidecar, body)
	if got != nil || !errors.Is(err, want) {
		t.Fatalf("Verify accepted invalid input or gave wrong error: snapshot present=%t, error=%v, want %v", got != nil, err, want)
	}
	return err.Error()
}

func TestVerifyPreservesExactBytesAndIsDeterministic(t *testing.T) {
	for _, tc := range []struct{ name, report string }{
		{"explicit empty array", emptyFixture}, {"report with findings", findingsFixture},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := []byte(tc.report + "\n")
			e, m := fixture(input)
			sidecar := encode(t, m)
			first, err := Verify(e, sidecar, input)
			if err != nil {
				t.Fatal(err)
			}
			second, err := Verify(e, sidecar, input)
			if err != nil {
				t.Fatal(err)
			}
			input[0] = '[' // Caller mutation must not change verified bytes.
			for _, verified := range []*VerifiedReport{first, second} {
				got, err := io.ReadAll(verified.Reader())
				if err != nil || string(got) != tc.report+"\n" {
					t.Fatalf("verified snapshot changed: err=%v, exact=%t", err, string(got) == tc.report+"\n")
				}
				if at := verified.ObservedAt(); at.Format(time.RFC3339) != m.ObservedAt || at.Location() != time.UTC {
					t.Fatalf("ObservedAt=%v, want %s UTC", at, m.ObservedAt)
				}
			}
		})
	}
}

func TestVerifyRejectsDifferentTrustedIdentityAndDigest(t *testing.T) {
	body := []byte(findingsFixture)
	for _, tc := range []struct {
		name   string
		change func(*manifest)
	}{
		{"repository", func(m *manifest) { m.Repository = "another/repo" }},
		{"commit", func(m *manifest) { m.Commit = strings.Repeat("cd", 20) }},
		{"workflow", func(m *manifest) { m.WorkflowID++ }},
		{"run", func(m *manifest) { m.RunID++ }},
		{"attempt", func(m *manifest) { m.RunAttempt++ }},
		{"artifact", func(m *manifest) { m.ArtifactID++ }},
		{"target", func(m *manifest) { m.Target = "other-target" }},
		{"scanner", func(m *manifest) { m.ScannerVersion = "v0.70.0" }},
		{"digest", func(m *manifest) { m.ReportSHA256 = strings.Repeat("01", 32) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, m := fixture(body)
			tc.change(&m)
			requireError(t, e, encode(t, m), body, ErrMismatch)
		})
	}
	t.Run("altered report bytes and forged digest", func(t *testing.T) {
		e, m := fixture(body)
		modified := append(bytes.Clone(body), '\n')
		requireError(t, e, encode(t, m), modified, ErrMismatch)
		digest := sha256.Sum256(modified)
		m.ReportSHA256 = hex.EncodeToString(digest[:])
		requireError(t, e, encode(t, m), modified, ErrMismatch)
	})
}

func TestVerifyRejectsUnverifiedSourceEvenWithEmptyResults(t *testing.T) {
	body := []byte(emptyFixture)
	for _, tc := range []struct {
		name     string
		change   func(*Expected, *manifest)
		wantText string
	}{
		{"permission denied", func(e *Expected, _ *manifest) { e.RetrievalOutcome = OutcomePermissionDenied }, "retrieval: permission denied"},
		{"scan failed", func(e *Expected, _ *manifest) { e.ScanOutcome = OutcomeFailed }, "scan: failed"},
		{"export unknown", func(e *Expected, _ *manifest) { e.ExportOutcome = OutcomeUnknown }, "export: unverified"},
		{"invalid retrieval outcome", func(e *Expected, _ *manifest) { e.RetrievalOutcome = Outcome(255) }, "retrieval: unverified"},
		{"manifest failed scan", func(_ *Expected, m *manifest) { m.ScanStatus = "failed" }, "manifest scan: failed"},
		{"manifest denied export", func(_ *Expected, m *manifest) { m.ExportStatus = "permission_denied" }, "manifest export: permission denied"},
		{"manifest empty export", func(_ *Expected, m *manifest) { m.ExportStatus = "" }, "manifest export: unverified"},
		{"manifest unknown export", func(_ *Expected, m *manifest) { m.ExportStatus = "unknown-payload-marker" }, "manifest export: unverified"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, m := fixture(body)
			tc.change(&e, &m)
			message := requireError(t, e, encode(t, m), body, ErrSource)
			if !strings.Contains(message, tc.wantText) || strings.Contains(message, "unknown-payload-marker") {
				t.Fatalf("Verify error=%q, want sanitized error containing %q", message, tc.wantText)
			}
		})
	}
}

func TestVerifyRejectsMissingInvalidOrAmbiguousManifest(t *testing.T) {
	body := []byte(emptyFixture)
	e, m := fixture(body)
	good := string(encode(t, m))
	for _, tc := range []struct{ name, sidecar string }{
		{"missing", ""},
		{"oversize", strings.Repeat(" ", MaxManifestBytes+1)},
		{"malformed", good[:len(good)-1]},
		{"invalid UTF-8", good[:len(good)-1] + ",\"unknown\":\"\xff\"}"},
		{"null", "null"},
		{"non-object", "[]"},
		{"trailing document", good + " {}"},
		{"unknown version", strings.Replace(good, ManifestVersion, "unknown-payload-marker", 1)},
		{"unknown source", strings.Replace(good, Source, "other-source", 1)},
		{"unsupported schema", strings.Replace(good, `"report_schema":2`, `"report_schema":3`, 1)},
		{"missing field", strings.Replace(good, `,"run_attempt":2`, "", 1)},
		{"unknown field", good[:len(good)-1] + `,"url":"unknown-payload-marker"}`},
		{"duplicate", good[:len(good)-1] + `,"source":"unknown-payload-marker"}`},
		{"escaped duplicate", good[:len(good)-1] + `,"r\u0075n_id":99}`},
		{"case alias", strings.Replace(good, `"run_id"`, `"RUN_ID"`, 1)},
		{"wrong scalar type", strings.Replace(good, `"run_id":62`, `"run_id":"62"`, 1)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			message := requireError(t, e, []byte(tc.sidecar), body, ErrManifest)
			if strings.Contains(message, "unknown-payload-marker") {
				t.Fatalf("Verify echoed input: %s", message)
			}
		})
	}
}

func TestVerifyRejectsMissingInvalidOrAmbiguousReport(t *testing.T) {
	for _, tc := range []struct{ name, report string }{
		{"missing", ""},
		{"whitespace", "\t\n "},
		{"oversize", strings.Repeat(" ", MaxReportBytes+1)},
		{"invalid UTF-8", `{"Results":["` + "\xff" + `"]}`},
		{"null", "null"},
		{"object without fields", "{}"},
		{"missing Results", `{"SchemaVersion":2,"ArtifactType":"filesystem"}`},
		{"null Results", strings.Replace(emptyFixture, "[]", "null", 1)},
		{"non-array Results", strings.Replace(emptyFixture, "[]", "{}", 1)},
		{"schema mismatch", strings.Replace(emptyFixture, `":2`, `":999`, 1)},
		{"unsupported type", strings.Replace(emptyFixture, "filesystem", "repository", 1)},
		{"duplicate critical field", emptyFixture[:len(emptyFixture)-1] + `,"Results":[]}`},
		{"case alias", emptyFixture[:len(emptyFixture)-1] + `,"reSUlts":[]}`},
		{"trailing document", emptyFixture + " {}"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := []byte(tc.report)
			e, m := fixture(body)
			requireError(t, e, encode(t, m), body, ErrReport)
		})
	}
}

func TestVerifyRejectsInvalidTrustedExpected(t *testing.T) {
	body := []byte(emptyFixture)
	for _, tc := range []struct {
		name   string
		change func(*Expected)
	}{
		{"missing repository", func(e *Expected) { e.Repository = "" }},
		{"repository URL", func(e *Expected) { e.Repository = "https://example.invalid/fixture/console" }},
		{"short commit", func(e *Expected) { e.Commit = e.Commit[:8] }},
		{"zero commit", func(e *Expected) { e.Commit = strings.Repeat("0", 40) }},
		{"missing attempt", func(e *Expected) { e.RunAttempt = 0 }},
		{"nonpositive artifact", func(e *Expected) { e.ArtifactID = -1 }},
		{"unconfigured target", func(e *Expected) { e.Target = "" }},
		{"target path", func(e *Expected) { e.Target = "dir/path" }},
		{"unpinned scanner", func(e *Expected) { e.ScannerVersion = "latest" }},
		{"digest absent", func(e *Expected) { e.ReportSHA256 = [sha256.Size]byte{} }},
		{"trusted observation absent", func(e *Expected) { e.ObservedAt = time.Time{} }},
		{"trusted observation not UTC", func(e *Expected) { e.ObservedAt = e.ObservedAt.In(time.FixedZone("JST", 9*60*60)) }},
		{"trusted observation before run", func(e *Expected) { e.ObservedAt = e.RunStartedAt.Add(-time.Second) }},
		{"trusted observation after artifact creation", func(e *Expected) { e.ObservedAt = e.ArtifactCreatedAt.Add(time.Second) }},
		{"verification time absent", func(e *Expected) { e.CheckedAt = time.Time{} }},
		{"no allowed age", func(e *Expected) { e.MaxAge = 0 }},
		{"artifact after check", func(e *Expected) { e.ArtifactCreatedAt = e.CheckedAt.Add(time.Minute) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, m := fixture(body)
			tc.change(&e)
			requireError(t, e, encode(t, m), body, ErrExpected)
		})
	}
}

func TestVerifyChecksUTCTimesAgainstTrustedBounds(t *testing.T) {
	body := []byte(emptyFixture)
	for _, tc := range []struct {
		name, observed, exported string
		want                     error
	}{
		{"non-UTC offset", "2026-12-09T03:01:00+09:00", "2026-12-08T18:02:00Z", ErrManifest},
		{"zero offset not Z", "2026-12-08T18:01:00+00:00", "2026-12-08T18:02:00Z", ErrManifest},
		{"missing observation", "", "2026-12-08T18:02:00Z", ErrManifest},
		{"before run", "2026-12-08T17:59:59Z", "2026-12-08T18:02:00Z", ErrManifest},
		{"export before observed", "2026-12-08T18:02:01Z", "2026-12-08T18:02:00Z", ErrManifest},
		{"export after artifact", "2026-12-08T18:02:00Z", "2026-12-08T18:03:00.001Z", ErrManifest},
		{"observation tampering within valid window", "2026-12-08T18:01:30Z", "2026-12-08T18:02:00Z", ErrMismatch},
		{"same observation with seconds fraction", "2026-12-08T18:01:00.000Z", "2026-12-08T18:02:00Z", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, m := fixture(body)
			m.ObservedAt, m.ExportedAt = tc.observed, tc.exported
			if tc.want == nil {
				if _, err := Verify(e, encode(t, m), body); err != nil {
					t.Fatal(err)
				}
				return
			}
			requireError(t, e, encode(t, m), body, tc.want)
		})
	}
	t.Run("age exact boundary then stale", func(t *testing.T) {
		e, m := fixture(body)
		e.CheckedAt = e.RunStartedAt.Add(e.MaxAge)
		if _, err := Verify(e, encode(t, m), body); err != nil {
			t.Fatalf("eligible age boundary rejected: %v", err)
		}
		e.CheckedAt = e.CheckedAt.Add(time.Nanosecond)
		requireError(t, e, encode(t, m), body, ErrStale)
		m.ObservedAt = e.CheckedAt.Format(time.RFC3339Nano)
		requireError(t, e, encode(t, m), body, ErrStale)
	})
}
