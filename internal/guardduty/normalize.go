// Package guardduty projects synthetic or offline GetFindings response bodies.
// It supports only regional EC2 instance findings from one trusted detector.
package guardduty

import (
	"errors"
	"fmt"
	"regexp"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/awswire"
)

var (
	// ErrScope signals an identity mismatch with the supplied source.
	ErrScope = errors.New("GuardDuty scope mismatch")
	// ErrMalformed signals unsupported or incomplete input.
	ErrMalformed = errors.New("GuardDuty finding malformed or unsupported")
	// ErrConflict signals contradictory evidence at the same source time.
	ErrConflict = errors.New("GuardDuty conflicting evidence at the same update time")
	instanceID  = regexp.MustCompile(`^i-[a-f0-9]{8}(?:[a-f0-9]{9})?$`)
	findingType = regexp.MustCompile(`^[A-Za-z0-9]+:EC2/[A-Za-z0-9._!+-]+$`)
)

type wireFinding struct {
	SchemaVersion, AccountID, Region, Partition, ARN, ID string
	CreatedAt, UpdatedAt, Type                           string
	Severity                                             *float64
	Service                                              struct {
		DetectorID string
		Archived   *bool
	}
	Resource struct {
		ResourceType    string
		InstanceDetails struct{ InstanceID string }
	}
}

// Observation holds only scoped digests, enumerated state and source clocks.
type Observation struct {
	Key, DetectorKey, NativeKey, AssetKey, TypeKey string
	Severity, RecordState                          string
	CreatedAt, ProviderUpdatedAt                   time.Time
}

// Version identifies a source finding at one provider update time.
func (o Observation) Version() (string, time.Time) { return o.Key, o.ProviderUpdatedAt }

// ParsePages checks all GetFindings responses against the independently
// supplied detector ID. EventBridge envelopes are a different contract.
func ParsePages(pages [][]byte, s awswire.Scope, detectorID string) ([]Observation, error) {
	if !s.Valid() || !awswire.ValidGuardDutyID(detectorID) {
		return nil, ErrScope
	}
	items, _, ok := awswire.DecodePages[wireFinding](pages, "findings")
	if !ok {
		return nil, ErrMalformed
	}
	obs, err := awswire.Latest(items, func(f wireFinding) (Observation, error) {
		return project(f, s, detectorID)
	}, func(a, b Observation) (Observation, error) {
		if a != b {
			return Observation{}, ErrConflict
		}
		return a, nil
	})
	if err != nil {
		return nil, fmt.Errorf("GuardDuty: %w", err)
	}
	return obs, nil
}

func project(f wireFinding, s awswire.Scope, detectorID string) (Observation, error) {
	detector, id, ok := s.GuardDutyIDs(f.ARN)
	if !ok || detector != detectorID || detector != f.Service.DetectorID || id != f.ID ||
		f.AccountID != s.Account || f.Region != s.Region || f.Partition != s.Partition {
		return Observation{}, ErrScope
	}
	instance := f.Resource.InstanceDetails.InstanceID
	if f.SchemaVersion != "2.0" || f.Resource.ResourceType != "Instance" || !instanceID.MatchString(instance) ||
		len(f.Type) > 100 || !findingType.MatchString(f.Type) || f.Severity == nil {
		return Observation{}, ErrMalformed
	}
	created, err := time.Parse(time.RFC3339Nano, f.CreatedAt)
	if err != nil || created.IsZero() {
		return Observation{}, ErrMalformed
	}
	updated, err := time.Parse(time.RFC3339Nano, f.UpdatedAt)
	if err != nil || updated.Before(created) {
		return Observation{}, ErrMalformed
	}
	state := "UNKNOWN"
	if f.Service.Archived != nil {
		state = "ACTIVE"
		if *f.Service.Archived {
			state = "ARCHIVED"
		}
	}
	arn := fmt.Sprintf("arn:%s:ec2:%s:%s:instance/%s", s.Partition, s.Region, s.Account, instance)
	return Observation{
		Key:         awswire.Hash("guardduty/v1", s.Partition, s.Account, s.Region, detector, id),
		DetectorKey: s.DetectorKey(detector), NativeKey: awswire.Hash(f.ARN), AssetKey: s.AssetKey(arn),
		TypeKey: awswire.TypeKey([]string{f.Type}), Severity: severity(*f.Severity), RecordState: state,
		CreatedAt: created.UTC(), ProviderUpdatedAt: updated.UTC(),
	}, nil
}

func severity(n float64) string {
	switch {
	case n >= 9 && n <= 10:
		return "CRITICAL"
	case n >= 7 && n <= 8.9:
		return "HIGH"
	case n >= 4 && n <= 6.9:
		return "MEDIUM"
	case n >= 1 && n <= 3.9:
		return "LOW"
	default:
		return "UNKNOWN"
	}
}
