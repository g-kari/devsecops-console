package adapter

import (
	"reflect"
	"testing"
)

func TestAWSVersionTypeAmbiguityIsASFFOnly(t *testing.T) {
	for _, tc := range []struct {
		name  string
		parse awsParser
	}{
		{"guardduty-2.0", direct},
		{"ocsf-1.6.0", ParseOCSF},
	} {
		v := mustAWS(t, tc.parse, awsOptions, awsFixture(t, tc.name)).Versions()[0]
		change := v
		change.Evidence.TypeKey = "other"
		if _, _, err := change.Merge(v); err == nil {
			t.Fatalf("%s accepted conflicting type", tc.name)
		}
	}
	base := awsFixture(t, "asff-2018-10-08")
	empty := awsEdit(t, base, `"Types":`, `"Other":`)
	plain := mustAWS(t, ParseASFF, awsOptions, empty).Versions()[0]
	tie := mustAWS(t, ParseASFF, awsOptions, empty, base).Versions()[0]
	// Both type keys are empty. The ambiguity flag itself is a change.
	got, changed, err := tie.Merge(plain)
	if err != nil || !changed || !reflect.DeepEqual(got, tie) {
		t.Fatalf("tie lost: got %+v, changed=%v err=%v", got, changed, err)
	}
	got, changed, err = plain.Merge(tie)
	if err != nil || changed || !reflect.DeepEqual(got, tie) {
		t.Fatalf("replay changed tie: got %+v, changed=%v err=%v", got, changed, err)
	}
	conflict := tie
	conflict.Evidence.RecordState = "ARCHIVED"
	if _, _, err := conflict.Merge(plain); err == nil {
		t.Fatal("classification ambiguity masked a record state conflict")
	}
}
