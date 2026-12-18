package adapter

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/awswire"
	"github.com/g-kari/dependabot-alert-notice/internal/model"
)

const (
	detector = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	native   = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	instance = "i-0123456789abcdef0"
)

var awsOptions = AWSOptions{
	Scope:       awswire.Scope{Partition: "aws", Account: "123456789012", Region: "us-east-1"},
	ObservedAt:  time.Date(2026, 12, 8, 0, 0, 0, 0, time.UTC),
	StaleBefore: time.Date(2026, 12, 7, 9, 0, 0, 0, time.UTC),
	RunID:       "906785ef-2492-408d-bd53-d927141e4d6a",
}

type awsParser func([][]byte, AWSOptions) (AWSBatch, error)

func direct(pages [][]byte, o AWSOptions) (AWSBatch, error) {
	return ParseGuardDuty(pages, o, detector)
}

func awsFixture(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "aws", name+".json"))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func awsEdit(t *testing.T, data string, changes ...string) string {
	t.Helper()
	for i := 0; i < len(changes); i += 2 {
		if !strings.Contains(data, changes[i]) {
			t.Fatalf("fixture missing %q", changes[i])
		}
		data = strings.ReplaceAll(data, changes[i], changes[i+1])
	}
	return data
}

func mustAWS(t *testing.T, parse awsParser, opts AWSOptions, pages ...string) AWSBatch {
	t.Helper()
	var data [][]byte
	for _, p := range pages {
		data = append(data, []byte(p))
	}
	b, err := parse(data, opts)
	if err != nil || len(b.Findings) == 0 {
		t.Fatalf("no AWS findings: %v", err)
	}
	raw, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"private-", detector, native, instance, "arn:"} {
		if strings.Contains(string(raw), s) {
			t.Fatalf("private value in projected output: %s", s)
		}
	}
	return b
}

func awsDetection(t *testing.T) string {
	return awsEdit(t, awsFixture(t, "ocsf-1.6.0"),
		"2002", "2004", "aws/inspector", "aws/guardduty", "inspector2:us-east-1:123456789012:finding/", "guardduty:us-east-1:123456789012:detector/"+detector+"/finding/",
		`"vulnerabilities": [{"cve": {"uid": "CVE-2099-10001"}}]`, `"activity_id": 1`,
		`"title":`, `"types": ["UnauthorizedAccess:EC2/SSHBruteForce"], "title":`)
}

func TestAWSFindingIdentityAcrossDeliveryPaths(t *testing.T) {
	asff := mustAWS(t, ParseASFF, awsOptions, awsFixture(t, "asff-2018-10-08"))
	ocsf := mustAWS(t, ParseOCSF, awsOptions, awsDetection(t))
	gd := mustAWS(t, direct, awsOptions, awsFixture(t, "guardduty-2.0"))
	if !asff.HasMore || !ocsf.HasMore || gd.HasMore {
		t.Fatal("pagination flags lost")
	}
	base := gd.Findings[0]
	ids := map[string]bool{}
	for _, b := range []AWSBatch{asff, ocsf, gd} {
		v := b.Findings[0]
		f, o, a, e := v.Finding, v.Observation, v.Asset, v.Evidence
		if f.ID == "" || ids[f.ID] || f.AssetID != a.ID || a.ID != base.Asset.ID || f.CanonicalKey == "" || f.CanonicalKey != base.Finding.CanonicalKey ||
			f.Category != "threat" || f.VulnerabilityID != "" || f.ToolName != "GuardDuty" || f.Severity != "high" || f.TriageStatus != model.TriageStatusNew ||
			f.SourceStatus != model.SourceStatusActive || o.FindingID != f.ID || o.Source == "" || o.SourceFindingID == "" || o.RawRef != "" ||
			o.IngestRunID != awsOptions.RunID || !o.ObservedAt.Equal(awsOptions.ObservedAt) || len(o.Fingerprint) != 64 || a.Region != awsOptions.Scope.Region || a.Account != awsOptions.Scope.Account ||
			e.NativeKey == "" || e.NativeKey != base.Evidence.NativeKey || e.DetectorKey == "" || e.DetectorKey != base.Evidence.DetectorKey || e.TypeKey == "" || e.ProductKey == "" {
			t.Fatalf("missing or collapsed source identity: %+v", v)
		}
		ids[f.ID] = true
	}
	if base.Evidence.CreatedAt.Hour() != 8 || base.Evidence.ProviderUpdatedAt.Hour() != 9 {
		t.Fatal("source times lost")
	}
}

func TestAWSProviderOrderReplayAndFreshness(t *testing.T) {
	for _, c := range []struct {
		name          string
		parse         awsParser
		before, after string
	}{
		{"asff-2018-10-08", ParseASFF, "HIGH", "LOW"},
		{"ocsf-1.6.0", ParseOCSF, `"severity_id": 4`, `"severity_id": 2`},
		{"guardduty-2.0", direct, "7.1", "2.1"},
	} {
		t.Run(c.name, func(t *testing.T) {
			page := awsFixture(t, c.name)
			older := awsEdit(t, page, "T09:", "T08:", c.before, c.after, instance, "i-fffffffffffffffff")
			expected := mustAWS(t, c.parse, awsOptions, page)
			if expected.Findings[0].Stale || !mustAWS(t, c.parse, awsOptions, older).Findings[0].Stale {
				t.Fatal("wrong source freshness at boundary")
			}
			for _, pages := range [][]string{{page, page, older}, {older, page, older}, {awsEdit(t, page, "private-", "discarded-")}} {
				actual := mustAWS(t, c.parse, awsOptions, pages...)
				if !reflect.DeepEqual(expected, actual) {
					t.Fatalf("replay or older resource changed evidence: %+v", actual)
				}
			}
			drift := awsEdit(t, older, "i-fffffffffffffffff", "i-eeeeeeeeeeeeeeeee")
			for _, bad := range []string{drift, awsEdit(t, older, "us-east-1", "us-west-1"), awsEdit(t, older, `"private-title"`, `"private-title", "TITLE":"private-duplicate"`)} {
				assertAWSRejected(t, c.parse, awsOptions, page, older, bad)
			}
			for _, scope := range []awswire.Scope{
				{Partition: "aws", Account: "111111111111", Region: "us-east-1"},
				{Partition: "aws", Account: "123456789012", Region: "us-west-2"},
				{Partition: "aws-cn", Account: "123456789012", Region: "cn-north-1"},
			} {
				opts := awsOptions
				opts.Scope = scope
				scoped := strings.NewReplacer("arn:aws:", "arn:"+scope.Partition+":", `"aws"`, `"`+scope.Partition+`"`, "123456789012", scope.Account, "us-east-1", scope.Region).Replace(page)
				v := mustAWS(t, c.parse, opts, scoped).Findings[0]
				a := expected.Findings[0]
				if a.Asset.ID == v.Asset.ID || a.Finding.ID == v.Finding.ID || a.Observation.SourceFindingID == v.Observation.SourceFindingID {
					t.Fatalf("collision across scopes: %+v", scope)
				}
				assertAWSRejected(t, c.parse, awsOptions, page, scoped)
			}
			second := awsEdit(t, page, native, strings.Repeat("c", 32))
			if got := mustAWS(t, c.parse, awsOptions, page, second); len(got.Findings) != 2 {
				t.Fatal("native IDs collapsed")
			}
		})
	}
}

func assertAWSRejected(t *testing.T, parse awsParser, opts AWSOptions, pages ...string) {
	t.Helper()
	var data [][]byte
	for _, p := range pages {
		data = append(data, []byte(p))
	}
	b, err := parse(data, opts)
	if err == nil || strings.Contains(err.Error(), "private-") || b.HasMore || len(b.Findings) != 0 {
		t.Fatalf("expected atomic rejection, got %v %v", b, err)
	}
}

func TestAWSScopeAndFormatRejection(t *testing.T) {
	a, o, g := awsFixture(t, "asff-2018-10-08"), awsFixture(t, "ocsf-1.6.0"), awsFixture(t, "guardduty-2.0")
	for _, bad := range []string{o, g,
		awsEdit(t, a, "ec2:us-east-1:123456789012", "s3::"),
		awsEdit(t, a, ":ec2:", ":lambda:"),
		awsEdit(t, a, ":detector/"+detector+"/finding", ":detector/"+strings.Repeat("d", 32)+"/finding"),
		awsEdit(t, a, "guardduty:us-east-1:123456789012", "guardduty:us-east-1:111111111111"),
		awsEdit(t, a, "::product", ":111111111111:product"),
		awsEdit(t, a, "2018-10-08", "private-version"),
		awsEdit(t, a, `"AwsAccountId":`, `"awsAccountId":"111111111111","AwsAccountId":`),
	} {
		assertAWSRejected(t, ParseASFF, awsOptions, bad)
		assertAWSRejected(t, ParseASFF, awsOptions, a, bad)
	}
	for _, bad := range []string{a, g,
		awsEdit(t, awsDetection(t), "guardduty:us-east-1", "guardduty:eu-west-2"),
		awsEdit(t, o, "aws/inspector", "aws/guardduty"),
		awsEdit(t, o, ":ec2:", ":lambda:"),
		awsEdit(t, o, `"modified_time_dt":`, `"created_time_dt":"2026-12-07T10:00:00Z","modified_time_dt":`),
	} {
		assertAWSRejected(t, ParseOCSF, awsOptions, bad)
		assertAWSRejected(t, ParseOCSF, awsOptions, o, bad)
	}
	for _, bad := range []string{a, o,
		awsEdit(t, g, "2.0", "3.0"), awsEdit(t, g, "T08:", "T10:"),
		awsEdit(t, g, detector, strings.Repeat("d", 32)),
		awsEdit(t, g, "/finding/"+native, "/finding/"+strings.Repeat("c", 32)),
		awsEdit(t, g, instance, "private-value"), awsEdit(t, g, "Instance", "AccessKey"),
	} {
		assertAWSRejected(t, direct, awsOptions, bad)
		assertAWSRejected(t, direct, awsOptions, g, bad)
	}
	badRun := awsOptions
	badRun.RunID = "private-secret"
	assertAWSRejected(t, direct, badRun, g)
}

func TestAWSWorkflowAmbiguityAndCVEs(t *testing.T) {
	a, o := awsFixture(t, "asff-2018-10-08"), awsFixture(t, "ocsf-1.6.0")
	for _, c := range []struct {
		parse        awsParser
		base, change string
	}{
		{ParseASFF, a, awsEdit(t, a, "NEW", "RESOLVED", "HIGH", "LOW")},
		{ParseOCSF, o, awsEdit(t, o, `"status_id": 1`, `"status_id": 4`, `"severity_id": 4`, `"severity_id": 2`)},
	} {
		v := mustAWS(t, c.parse, awsOptions, c.change).Findings[0]
		if v.Finding.SourceStatus != model.SourceStatusResolved || v.Finding.TriageStatus != model.TriageStatusNew {
			t.Fatalf("local triage changed: %+v", v)
		}
		for _, pages := range [][]string{{c.base, c.change, c.base}, {c.change, c.base, c.change}} {
			x := mustAWS(t, c.parse, awsOptions, pages...).Findings[0]
			if x.Finding.SourceStatus != model.SourceStatusUnknown || x.Finding.Severity != "unknown" || !x.Evidence.StatusAmbiguous || !x.Evidence.SeverityAmbiguous {
				t.Fatalf("arrival order resolved ambiguity: %+v", x)
			}
		}
	}
	v := mustAWS(t, ParseOCSF, awsOptions, o).Findings[0]
	if v.Finding.VulnerabilityID != "CVE-2099-10001" || v.Finding.Category != "vulnerability" {
		t.Fatalf("lost Inspector CVE: %+v", v)
	}
	multi := awsEdit(t, o, `"vulnerabilities": [`, `"vulnerabilities": [{"cve":{"uid":"CVE-2099-10002"}},`)
	m := mustAWS(t, ParseOCSF, awsOptions, multi).Findings[0]
	if len(m.Evidence.CVEs) != 2 || m.Finding.VulnerabilityID != "" || m.Finding.ID != v.Finding.ID {
		t.Fatalf("ambiguous CVE became identity: %+v", m)
	}
}

func TestAWSAssetsDetectorsAndRunsRemainDistinct(t *testing.T) {
	a := awsFixture(t, "asff-2018-10-08")
	alt := strings.Repeat("d", 32)
	v := mustAWS(t, ParseASFF, awsOptions, a, awsEdit(t, a, detector, alt))
	if len(v.Findings) != 2 || v.Findings[0].Finding.CanonicalKey == v.Findings[1].Finding.CanonicalKey || v.Findings[0].Evidence.DetectorKey == v.Findings[1].Evidence.DetectorKey {
		t.Fatal("same finding number in two detectors collapsed")
	}
	second := `{"Type":"AwsEc2Instance","Id":"arn:aws:ec2:us-east-1:123456789012:instance/i-fffffffffffffffff"}`
	multi := awsEdit(t, a, `"Resources": [`, `"Resources": [`+second+","+second+",")
	m := mustAWS(t, ParseASFF, awsOptions, multi, multi)
	if len(m.Findings) != 2 {
		t.Fatalf("got %d findings, want two assets", len(m.Findings))
	}
	x, y := m.Findings[0], m.Findings[1]
	if x.Asset.ID == y.Asset.ID || x.Finding.ID == y.Finding.ID || x.Observation.ID == y.Observation.ID || x.Observation.SourceFindingID != y.Observation.SourceFindingID {
		t.Fatal("asset expansion lost source or finding identity")
	}
	opts := awsOptions
	opts.RunID = "206785ef-2492-408d-bd53-d927141e4d6b"
	opts.ObservedAt = opts.ObservedAt.Add(time.Hour)
	z := mustAWS(t, ParseASFF, opts, multi).Findings[0]
	if x.Observation.ID == z.Observation.ID || x.Finding.ID != z.Finding.ID || x.Observation.Fingerprint != z.Observation.Fingerprint {
		t.Fatal("ingestion time or run leaked into evidence identity")
	}
}

func TestAWSInspectorMatchesItsNativeARNAndOnlyProjectsIndividualCVEs(t *testing.T) {
	a := awsFixture(t, "asff-2018-10-08")
	inspector := awsEdit(t, a, "/aws/guardduty", "/aws/inspector",
		"arn:aws:guardduty:us-east-1:123456789012:detector/"+detector+"/finding/", "arn:aws:inspector2:us-east-1:123456789012:finding/",
		"arn:aws:guardduty:us-east-1:123456789012:detector/"+detector, "AWSInspector",
		`"Types": ["TTPs/Initial Access/UnauthorizedAccess:EC2-SSHBruteForce"]`, `"Vulnerabilities": [{"Id":"CVE-2099-10001","Vendor":{"Name":"private-name"}}]`)
	x := mustAWS(t, ParseASFF, awsOptions, inspector).Findings[0]
	y := mustAWS(t, ParseOCSF, awsOptions, awsFixture(t, "ocsf-1.6.0")).Findings[0]
	if x.Finding.VulnerabilityID != "CVE-2099-10001" || x.Evidence.NativeKey != y.Evidence.NativeKey || x.Finding.ID == y.Finding.ID || x.Asset.ID != y.Asset.ID {
		t.Fatalf("Inspector source mapping: %+v", x)
	}
	assertAWSRejected(t, ParseASFF, awsOptions, awsEdit(t, a, "/aws/guardduty", "/aws/inspector"))
	assertAWSRejected(t, ParseASFF, awsOptions, inspector, awsEdit(t, inspector, "CVE-2099-10001", "CVE-2099-10002"))
}

func TestAWSArchiveAndUnknownSeverityDoNotResolve(t *testing.T) {
	g := awsFixture(t, "guardduty-2.0")
	a := awsFixture(t, "asff-2018-10-08")
	for _, v := range []AWSFinding{
		mustAWS(t, direct, awsOptions, awsEdit(t, g, "7.1", "11", "false", "true")).Findings[0],
		mustAWS(t, ParseASFF, awsOptions, awsEdit(t, a, "HIGH", "private-severity", "ACTIVE", "ARCHIVED")).Findings[0],
	} {
		if v.Evidence.RecordState != "ARCHIVED" || v.Finding.Severity != "unknown" || v.Finding.SourceStatus != model.SourceStatusUnknown || v.Finding.TriageStatus != model.TriageStatusNew {
			t.Fatalf("inferred resolution: %+v", v)
		}
	}
}
