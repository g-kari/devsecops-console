package adapter

import (
	"encoding/json"
	"reflect"
	"testing"
)

func TestASFFMutableTypesDoNotRejectNewerEvidence(t *testing.T) {
	base := awsFixture(t, "asff-2018-10-08")
	other := awsEdit(t, base, "TTPs/Initial Access/UnauthorizedAccess:EC2-SSHBruteForce", "Unusual Behaviors/private-alternate")
	newer := awsEdit(t, other, "T09:", "T10:", "HIGH", "LOW")
	want := mustAWS(t, ParseASFF, awsOptions, newer)
	before := mustAWS(t, ParseASFF, awsOptions, base).Findings[0]
	for _, order := range [][]string{{base, other, base}, {other, base, other}} {
		tie := mustAWS(t, ParseASFF, awsOptions, order...).Findings[0]
		if tie.Evidence.TypeKey != "" || !tie.Evidence.TypeAmbiguous || tie.Evidence.SeverityAmbiguous || tie.Evidence.StatusAmbiguous ||
			tie.Finding.ID != before.Finding.ID || tie.Observation.Fingerprint == before.Observation.Fingerprint {
			t.Fatalf("classification tie must clear only the ambiguous classification: %+v", tie)
		}
		for _, pages := range [][]string{append(order, newer), append([]string{newer}, order...)} {
			if got := mustAWS(t, ParseASFF, awsOptions, pages...); !reflect.DeepEqual(got, want) {
				t.Fatalf("newer finding blocked by an older type edit: %+v", got)
			}
		}
	}
	conflict := awsEdit(t, other, instance, "i-fffffffffffffffff")
	assertAWSRejected(t, ParseASFF, awsOptions, newer, base, conflict)
}

func TestASFFRequiredFieldsAndNullVulnerabilities(t *testing.T) {
	a := awsFixture(t, "asff-2018-10-08")
	inspector := awsEdit(t, a,
		"/aws/guardduty", "/aws/inspector",
		"arn:aws:guardduty:us-east-1:123456789012:detector/"+detector+"/finding/", "arn:aws:inspector2:us-east-1:123456789012:finding/",
		"arn:aws:guardduty:us-east-1:123456789012:detector/"+detector, "AWSInspector",
		`"Types":`, `"Vulnerabilities": [{"Id":"CVE-2099-10001"}], "Types":`)
	mustAWS(t, ParseASFF, awsOptions, inspector)
	for name, data := range map[string]string{"guardduty": a, "inspector": inspector} {
		for _, field := range []string{"CreatedAt", "GeneratorId"} {
			for label, replacement := range map[string]string{"absent": "", "null": "null", "empty": `""`, "blank": `"  "`} {
				t.Run(name+"/"+field+"/"+label, func(t *testing.T) {
					var page struct{ Findings []map[string]json.RawMessage }
					if err := json.Unmarshal([]byte(data), &page); err != nil {
						t.Fatal(err)
					}
					if replacement == "" {
						delete(page.Findings[0], field)
					} else {
						page.Findings[0][field] = json.RawMessage(replacement)
					}
					bad, err := json.Marshal(page)
					if err != nil {
						t.Fatal(err)
					}
					assertAWSRejected(t, ParseASFF, awsOptions, string(bad))
					assertAWSRejected(t, ParseASFF, awsOptions, data, string(bad))
				})
			}
		}
	}
	for _, entry := range []string{"null", "{}", `{"Id":null}`, `{"Id":" "}`} {
		for _, pair := range []string{entry + `,{"Id":"CVE-2099-10001"}`, `{"Id":"CVE-2099-10001"},` + entry} {
			bad := awsEdit(t, inspector, `{"Id":"CVE-2099-10001"}`, pair)
			assertAWSRejected(t, ParseASFF, awsOptions, inspector, bad)
		}
	}
}
