package asff

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

var scope = Scope{Partition: "aws", Account: "123456789012", Region: "us-east-1"}

func finding(sev, updated string) string {
	return `{"SchemaVersion":"2018-10-08","AwsAccountId":"123456789012","Region":"us-east-1",
		"ProductArn":"arn:aws:securityhub:us-east-1::product/aws/guardduty",
		"Id":"arn:aws:guardduty:us-east-1:123456789012:detector/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/finding/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
		"GeneratorId":"arn:aws:guardduty:us-east-1:123456789012:detector/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		"CreatedAt":"2026-12-07T09:00:00Z","Types":["TTPs/Initial Access"],
		"UpdatedAt":"` + updated + `","Title":"sensitive title",
		"Description":"arbitrary private details","Severity":{"Label":"` + sev + `"},
		"RecordState":"ARCHIVED","Workflow":{"Status":"NEW"},
		"Resources":[{"Type":"AwsEc2Instance","Id":"arn:aws:ec2:us-east-1:123456789012:instance/i-private","Details":{"sensitive":"value"}}]}`
}

const t0 = "2026-12-07T10:00:00Z"
const t1 = "2026-12-07T10:10:00Z"

func batch(fs ...string) []byte { return []byte(`{"Findings":[` + strings.Join(fs, ",") + `]}`) }
func TestReplayAndOutOfOrderUseProviderClock(t *testing.T) {
	base := finding("HIGH", t0)
	newer := finding("LOW", t1)
	for _, entries := range [][]string{{base, newer, base}, {newer, base, newer}} {
		o, err := ParsePage(batch(entries...), scope)
		if err != nil || len(o.Observations) != 1 || o.Observations[0].Severity != "LOW" {
			t.Fatalf("wanted 1 LOW observation, got %#v %v", o, err)
		}
		if o.Observations[0].RecordState != "ARCHIVED" || o.Observations[0].WorkflowStatus != "NEW" {
			t.Fatal("record state and remediation workflow must stay separate")
		}
	}
	changed := strings.Replace(finding("LOW", t0), `"Status":"NEW"`, `"Status":"RESOLVED"`, 1)
	for _, events := range [][]string{{base, changed, base}, {changed, base, changed}} {
		out, err := ParsePage(batch(events...), scope)
		if err != nil || len(out.Observations) != 1 {
			t.Fatalf("customer update may share provider timestamp: %#v %v", out, err)
		}
		o := out.Observations[0]
		if !o.SeverityAmbiguous || !o.WorkflowAmbiguous || o.Severity != "UNKNOWN" || o.WorkflowStatus != "UNKNOWN" {
			t.Fatalf("independent customer update must remain ambiguous: %#v", o)
		}
	}
	conflict := strings.Replace(base, `"RecordState":"ARCHIVED"`, `"RecordState":"ACTIVE"`, 1)
	for _, events := range [][]string{{base, conflict, newer}, {newer, conflict, base}, {conflict, newer, base}} {
		if _, err := ParsePage(batch(events...), scope); !errors.Is(err, ErrConflict) {
			t.Fatalf("provider disagreement must fail regardless of arrival order, got %v", err)
		}
	}
}
func TestScopeMismatchRejectsWholePage(t *testing.T) {
	f := finding("HIGH", t0)
	for _, bad := range []string{
		strings.Replace(f, `"AwsAccountId":"123456789012"`, `"AwsAccountId":"222222222222"`, 1),
		strings.Replace(f, `ec2:us-east-1:123456789012`, `ec2:us-east-1:222222222222`, 1),
		strings.Replace(f, `securityhub:us-east-1`, `securityhub:us-west-1`, 1),
	} {
		p, err := ParsePage(batch(f, bad), scope)
		if !errors.Is(err, ErrScope) || len(p.Observations) != 0 {
			t.Fatalf("scope failure must not return data: %#v %v", p, err)
		}
	}
}
func TestProjectionAndPaginationDoNotExposePrivateInput(t *testing.T) {
	p, err := ParsePage([]byte(`{"NextToken":"opaque-private-token","Findings":[`+finding("HIGH", t0)+`]}`), scope)
	if err != nil || !p.HasMore || len(p.Observations) != 1 {
		t.Fatalf("wrong page: %#v %v", p, err)
	}
	b, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"opaque-private-token", "sensitive title", "arbitrary private details", "arn:", strings.Repeat("a", 32), strings.Repeat("b", 32), "i-private"} {
		if strings.Contains(string(b), s) {
			t.Fatalf("projection leaked %s", s)
		}
	}
	partner := strings.Replace(finding("HIGH", t0), "::product/aws/guardduty", "::product/3coresec/3coresec", 1)
	out, err := ParsePage(batch(finding("HIGH", t0), partner), scope)
	if err != nil || len(out.Observations) != 2 {
		t.Fatalf("vendor ID collisions must stay distinct, got %#v %v", out, err)
	}
}
