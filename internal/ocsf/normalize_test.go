package ocsf

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

var account = Scope{Partition: "aws", Account: "123456789012", Region: "us-east-1"}

func finding() string {
	return `{
 "class_uid":2002, "severity_id":4, "status_id":1,
 "cloud":{"provider":"AWS","cloud_partition":"aws","region":"us-east-1","account":{"uid":"123456789012"}},
 "metadata":{"version":"1.6.0","uid":"private-hub-id","product":{"uid":"arn:aws:securityhub:us-east-1::productv2/aws/inspector"}},
 "finding_info":{"uid":"arn:aws:inspector2:us-east-1:123456789012:finding/synthetic-id","modified_time":1796781600000,"modified_time_dt":"2026-12-09T02:00:00.000123Z","desc":"private-description"},
 "resources":[{"uid":"arn:aws:ec2:us-east-1:123456789012:instance/i-synthetic","type":"AWS::EC2::Instance","owner":{"account":{"uid":"123456789012"}},"cloud_partition":"aws","region":"us-east-1","tags":[{"value":"private-tag"}]}],
 "vulnerabilities":[{"cve":{"uid":"CVE-2099-12345"},"desc":"private-vulnerability"}],"comment":"private-comment"
 }`
}

func batch(fs ...string) []byte { return []byte(`{"Findings":[` + strings.Join(fs, ",") + `]}`) }

func edit(s, old, replacement string) string {
	if !strings.Contains(s, old) {
		panic("broken synthetic test fixture")
	}
	return strings.Replace(s, old, replacement, 1)
}

func TestPageProjection(t *testing.T) {
	f := finding()
	second := edit(f, "finding/synthetic-id", "finding/second-id")
	multi := edit(second, `"resources":[`, `"resources":[{"uid":"arn:aws:ec2:us-east-1:123456789012:instance/i-other","type":"AWS::EC2::Instance"},`)
	input := edit(string(batch(f, f, multi)), `"Findings":`, `"NextToken":"private-token","Findings":`)
	p, err := ParsePage([]byte(input), account)
	if err != nil || !p.HasMore || len(p.Observations) != 2 {
		t.Fatalf("bad result: %+v %v", p, err)
	}
	for _, v := range p.Observations {
		if v.SourceStatus != "NEW" || v.Severity != "HIGH" || !slices.Equal(v.CVEs, []string{"CVE-2099-12345"}) || !v.ProviderUpdatedAt.Equal(time.UnixMilli(1796781600000)) {
			t.Fatalf("unexpected projection: %+v", v)
		}
	}
	if len(p.Observations[0].ResourceKeys)+len(p.Observations[1].ResourceKeys) != 3 {
		t.Fatalf("distinct resources lost: %+v", p)
	}
	output, _ := json.Marshal(p)
	for _, value := range []string{"private-", "synthetic-id", "i-synthetic", "arn:", "productv2"} {
		if strings.Contains(string(output), value) {
			t.Fatal("projection includes private input")
		}
	}
}

func TestSameProviderTimeEditsDoNotFabricateResolution(t *testing.T) {
	f := finding()
	edited := edit(edit(f, `"status_id":1`, `"status_id":4`), `"severity_id":4`, `"severity_id":2`)
	for _, entries := range [][]string{{f, edited, f}, {edited, f, edited}} {
		p, err := ParsePage(batch(entries...), account)
		if err != nil || len(p.Observations) != 1 {
			t.Fatalf("bad observations: %+v %v", p, err)
		}
		o := p.Observations[0]
		if !o.StatusAmbiguous || !o.SeverityAmbiguous || o.SourceStatus != "UNKNOWN" || o.Severity != "UNKNOWN" {
			t.Fatalf("source update incorrectly ordered: %+v", o)
		}
	}
	newer := edit(edit(edited, "1796781600000", "1796785200000"), "T02:", "T03:")
	for _, entries := range [][]string{{newer, f}, {f, newer}} {
		p, err := ParsePage(batch(entries...), account)
		if err != nil || len(p.Observations) != 1 || p.Observations[0].Severity != "LOW" {
			t.Fatalf("latest provider time lost: %+v %v", p, err)
		}
	}
	drift := edit(f, "i-synthetic", "i-other")
	for _, entries := range [][]string{{newer, drift, f}, {f, newer, drift}} {
		if _, err := ParsePage(batch(entries...), account); !errors.Is(err, ErrConflict) {
			t.Fatalf("even older conflicts must be detected: %v", err)
		}
	}
}

func TestOneBadFindingRejectsWholePage(t *testing.T) {
	f := finding()
	for _, c := range []struct {
		name, old, new string
		want           error
	}{
		{"wrong account", `"account":{"uid":"123456789012"}`, `"account":{"uid":"222222222222"}`, ErrScope},
		{"wrong region", "securityhub:us-east-1", "securityhub:us-west-1", ErrScope},
		{"wrong partition", "arn:aws:securityhub", "arn:aws-us-gov:securityhub", ErrScope},
		{"other product", "aws/inspector", "aws/guardduty", ErrUnsupported},
		{"resource ARN outside scope", "ec2:us-east-1:123456789012", "ec2:us-east-1:222222222222", ErrScope},
		{"resource owner conflicts", `"owner":{"account":{"uid":"123456789012"}}`, `"owner":{"account":{"uid":"222222222222"}}`, ErrScope},
		{"resource region conflicts", `"cloud_partition":"aws","region":"us-east-1","tags"`, `"cloud_partition":"aws","region":"us-west-1","tags"`, ErrScope},
		{"global resource not inferred", "ec2:us-east-1:123456789012:instance/i-synthetic", "s3:::bucket", ErrScope},
		{"native ARN outside scope", "inspector2:us-east-1:123456789012", "inspector2:us-east-1:222222222222", ErrScope},
		{"unknown version", "1.6.0", "1.4.0-dev", ErrUnsupported},
		{"unknown class", "2002", "2004", ErrUnsupported},
		{"no provider clock", `"modified_time":1796781600000,"modified_time_dt":"2026-12-09T02:00:00.000123Z",`, "", ErrMalformed},
		{"clock disagrees", "T02:", "T03:", ErrMalformed},
		{"non-object finding", f, "null", ErrUnsupported},
		{"casefold duplicate", `"class_uid":2002`, `"class_uid":2002,"CLASS_UID":2002`, ErrMalformed},
		{"duplicate nested metadata", `"version":"1.6.0"`, `"version":"1.6.0","version":"1.6.0"`, ErrMalformed},
		{"invalid CVE token", "CVE-2099-12345", "private-cve-value", ErrMalformed},
	} {
		t.Run(c.name, func(t *testing.T) {
			p, err := ParsePage(batch(f, edit(f, c.old, c.new)), account)
			if !errors.Is(err, c.want) || p.HasMore || len(p.Observations) != 0 || strings.Contains(err.Error(), "private-") {
				t.Fatalf("must reject page without data: %+v %v", p, err)
			}
		})
	}
}

func TestUnknownStatusAndEmptyPageRemainUnknown(t *testing.T) {
	f := edit(edit(edit(finding(), `"status_id":1`, `"status_id":199`), `"severity_id":4`, `"severity_id":199`), `"cve":{"uid":"CVE-2099-12345"},`, "")
	p, err := ParsePage(batch(f), account)
	if err != nil || len(p.Observations) != 1 || p.Observations[0].SourceStatus != "UNKNOWN" || p.Observations[0].Severity != "UNKNOWN" || len(p.Observations[0].CVEs) != 0 {
		t.Fatalf("invented unsupported state: %+v %v", p, err)
	}
	p, err = ParsePage([]byte(`{"Findings":[],"NextToken":null}`), account)
	if err != nil || p.HasMore || p.Observations == nil || len(p.Observations) != 0 {
		t.Fatalf("not an observed empty page: %+v %v", p, err)
	}
	for _, data := range [][]byte{
		[]byte(`{}`), []byte(`{"Findings":null}`), []byte(`{"Findings":[]} {}`),
		[]byte(`{"Findings":[],"NextToken":""}`), []byte(strings.Repeat(" ", 2<<20+1)),
		[]byte(`{"Findings":[],"future":` + strings.Repeat("[", 70) + strings.Repeat("]", 70) + `}`),
		batch(slices.Repeat([]string{finding()}, 101)...),
	} {
		if _, err = ParsePage(data, account); !errors.Is(err, ErrMalformed) {
			t.Fatal("ambiguous, malformed or oversized page accepted")
		}
	}
}

func TestDistinctAccountRegionAndPartition(t *testing.T) {
	base, err := ParsePage(batch(finding()), account)
	if err != nil || len(base.Observations) != 1 {
		t.Fatalf("base fixture: %v", err)
	}
	first := base.Observations[0]
	for _, c := range []Scope{
		{Partition: "aws", Account: "222222222222", Region: "us-east-1"},
		{Partition: "aws", Account: "123456789012", Region: "us-west-2"},
		{Partition: "aws-cn", Account: "123456789012", Region: "cn-north-1"},
		{Partition: "aws-us-gov", Account: "123456789012", Region: "us-gov-west-1"},
	} {
		t.Run(c.Partition+"-"+c.Account+"-"+c.Region, func(t *testing.T) {
			f := strings.NewReplacer("123456789012", c.Account, "us-east-1", c.Region, "arn:aws:", "arn:"+c.Partition+":", `"cloud_partition":"aws"`, `"cloud_partition":"`+c.Partition+`"`).Replace(finding())
			p, err := ParsePage(batch(f), c)
			if err != nil || len(p.Observations) != 1 {
				t.Fatalf("different scope fixture: %v", err)
			}
			second := p.Observations[0]
			if second.Key == first.Key || slices.Equal(first.ResourceKeys, second.ResourceKeys) {
				t.Fatal("identity merged between AWS scopes")
			}
			if _, err = PreferObservation(first, second); !errors.Is(err, ErrScope) {
				t.Fatalf("scope comparison not rejected: %v", err)
			}
		})
	}
}

func TestAlternateClockEncodingAndResourceOrderDoNotCreateDuplicates(t *testing.T) {
	orig := edit(finding(), `"resources":[`, `"resources":[{"uid":"arn:aws:ec2:us-east-1:123456789012:instance/i-other","type":"AWS::EC2::Instance"},`)
	reversed := edit(finding(), `"tags":[{"value":"private-tag"}]}`, `"tags":[{"value":"private-tag"}]},{"uid":"arn:aws:ec2:us-east-1:123456789012:instance/i-other","type":"AWS::EC2::Instance"}`)
	orig = edit(orig, `,"modified_time_dt":"2026-12-09T02:00:00.000123Z"`, "")
	reversed = edit(reversed, `"modified_time":1796781600000,`, "")
	p, err := ParsePage(batch(orig, reversed), account)
	if err != nil || len(p.Observations) != 1 || len(p.Observations[0].ResourceKeys) != 2 {
		t.Fatalf("same evidence differentiated: %+v %v", p, err)
	}
	if _, err = ParsePage([]byte(`{"Findings":[],"NextToken":"a","NextToKen":"b"}`), account); !errors.Is(err, ErrMalformed) {
		t.Fatalf("ambiguous Unicode-folded key accepted: %v", err)
	}
}
