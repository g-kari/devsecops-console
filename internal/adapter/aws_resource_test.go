package adapter

import (
	"reflect"
	"strings"
	"testing"
)

func TestAWSResourceTypeAndAlternateARN(t *testing.T) {
	a := awsFixture(t, "asff-2018-10-08")
	o := awsDetection(t)
	ec2 := "arn:aws:ec2:us-east-1:123456789012:instance/" + instance
	lambda := "arn:aws:lambda:us-east-1:123456789012:function:synthetic"
	for _, bad := range []string{
		awsEdit(t, a, "AwsEc2Instance", "AwsLambdaFunction"),
		awsEdit(t, a, "AwsEc2Instance", "AwsEc2Volume"),
		awsEdit(t, a, ec2, lambda),
		awsEdit(t, a, "AwsEc2Instance", "AwsUnknown"),
	} {
		assertAWSRejected(t, ParseASFF, awsOptions, bad)
		assertAWSRejected(t, ParseASFF, awsOptions, a, bad)
	}
	mustAWS(t, ParseASFF, awsOptions, awsEdit(t, a, ec2, lambda, "AwsEc2Instance", "AwsLambdaFunction"))
	short := awsEdit(t, o, ec2, instance+`", "uid_alt": "`+ec2)
	if !reflect.DeepEqual(mustAWS(t, ParseOCSF, awsOptions, o), mustAWS(t, ParseOCSF, awsOptions, short, o)) {
		t.Fatal("alternate resource syntax changed asset or observation identity")
	}
	foreign := awsEdit(t, o, ec2, ec2+`", "uid_alt": "`+strings.Replace(ec2, "123456789012", "222222222222", 1))
	assertAWSRejected(t, ParseOCSF, awsOptions, o, foreign)
	assertAWSRejected(t, ParseOCSF, awsOptions, o, awsEdit(t, o, "AWS::EC2::Instance", "AWS::Lambda::Function"))
}
