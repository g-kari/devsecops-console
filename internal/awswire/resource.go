// Package awswire validates the supported AWS resource identities offline.
package awswire

import (
	"regexp"
	"strings"
)

var resourceName = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)

// ResourceID returns the native ID only for a matching CloudFormation type,
// ARN service and resource path. Callers check the ARN's scope separately.
func ResourceID(kind, service, path string) (string, bool) {
	var wantService, prefix, idPrefix string
	switch kind {
	case "AWS::EC2::Instance":
		wantService, prefix, idPrefix = "ec2", "instance/", "i-"
	case "AWS::EC2::Volume":
		wantService, prefix, idPrefix = "ec2", "volume/", "vol-"
	case "AWS::EC2::NetworkInterface":
		wantService, prefix, idPrefix = "ec2", "network-interface/", "eni-"
	case "AWS::Lambda::Function":
		wantService, prefix = "lambda", "function:"
	default:
		return "", false
	}
	id, ok := strings.CutPrefix(path, prefix)
	if !ok || service != wantService || !strings.HasPrefix(id, idPrefix) || len(id) <= len(idPrefix) || !resourceName.MatchString(id) {
		return "", false
	}
	return id, true
}
