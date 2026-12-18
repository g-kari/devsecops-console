package ocsf

import (
	"errors"
	"strings"
	"testing"
)

func TestResourceIdentifiersAndTypeMustAgree(t *testing.T) {
	const instance = "arn:aws:ec2:us-east-1:123456789012:instance/i-synthetic"
	const function = "arn:aws:lambda:us-east-1:123456789012:function:synthetic"
	const ec2 = "AWS::EC2::Instance"
	const lambda = "AWS::Lambda::Function"
	withAlt := func(uid, alt string) string {
		return edit(finding(), `"uid":"`+instance+`"`, `"uid":"`+uid+`","uid_alt":`+alt)
	}
	quote := func(value string) string { return `"` + value + `"` }
	for name, bad := range map[string]string{
		"other account":            withAlt(instance, quote(edit(instance, "123456789012", "222222222222"))),
		"other partition":          withAlt(instance, quote(edit(instance, "arn:aws:", "arn:aws-cn:"))),
		"other region":             withAlt(instance, quote(edit(instance, "us-east-1", "us-east-2"))),
		"other resource":           withAlt(instance, quote(edit(instance, "i-synthetic", "i-other"))),
		"other service":            withAlt(instance, quote(function)),
		"short id differs":         withAlt("i-other", quote(instance)),
		"short id and foreign ARN": withAlt("i-synthetic", quote(edit(instance, "123456789012", "222222222222"))),
		"global":                   withAlt(instance, quote("arn:aws:s3:::private-bucket")),
		"empty":                    withAlt(instance, quote("")),
		"null":                     withAlt(instance, "null"),
		"malformed":                withAlt(instance, quote("private-value")),
		"lambda type on instance":  edit(finding(), ec2, lambda),
		"instance type on lambda":  edit(finding(), instance, function),
		"same service wrong type":  edit(finding(), ec2, "AWS::EC2::Volume"),
		"unknown type":             edit(finding(), ec2, "AWS::Unknown::Thing"),
		"incorrect lambda prefix":  edit(edit(finding(), ec2, lambda), instance, edit(function, "function:", "layer:")),
	} {
		t.Run(name, func(t *testing.T) {
			for _, input := range [][]byte{batch(bad), batch(finding(), bad)} {
				out, err := ParsePage(input, account)
				if !errors.Is(err, ErrScope) || len(out.Observations) != 0 || out.HasMore || strings.Contains(err.Error(), "private-") {
					t.Fatalf("expected scope rejection without output, got %v and %d observations", err, len(out.Observations))
				}
			}
		})
	}
	p, err := ParsePage(batch(finding(), withAlt(instance, quote(instance)), withAlt("i-synthetic", quote(instance))), account)
	if err != nil || len(p.Observations) != 1 || len(p.Observations[0].ResourceKeys) != 1 {
		t.Fatalf("equivalent identifiers must replay once: %+v, %v", p, err)
	}
	goodLambda := edit(edit(finding(), ec2, lambda), instance, function)
	if _, err := ParsePage(batch(goodLambda), account); err != nil {
		t.Fatalf("matching Lambda resource rejected: %v", err)
	}
}
