package awscollect

import (
	"encoding/json"
	"regexp"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/adapter"
	"github.com/g-kari/dependabot-alert-notice/internal/awswire"
)

var eventID = regexp.MustCompile(`^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$`)

// Event identifies the delivery separately from its native finding version.
type Event struct {
	Key, Digest string
	Batch       adapter.AWSBatch
}

// ParseEvent accepts only the tested single-finding EventBridge shapes from
// an independently allowed target. The caller is responsible for transport
// authentication. No public HTTP receiver is installed.
func ParseEvent(t Target, body []byte, at time.Time, runID string) (Event, error) {
	if !t.Valid() || !awswire.ValidDocument(body, 256<<10) {
		return Event{}, ErrQuarantine
	}
	var envelope map[string]json.RawMessage
	if json.Unmarshal(body, &envelope) != nil {
		return Event{}, ErrQuarantine
	}
	var id, source, kind, account, region, version string
	var emitted time.Time
	for key, dest := range map[string]any{"id": &id, "source": &source, "detail-type": &kind, "account": &account, "region": &region, "version": &version, "time": &emitted} {
		if json.Unmarshal(envelope[key], dest) != nil {
			return Event{}, ErrQuarantine
		}
		delete(envelope, key)
	}
	detail := envelope["detail"]
	delete(envelope, "detail")
	if raw, ok := envelope["resources"]; ok {
		var resources []string
		if json.Unmarshal(raw, &resources) != nil || resources == nil || len(resources) != 0 {
			return Event{}, ErrQuarantine
		}
		delete(envelope, "resources")
	}
	if len(envelope) != 0 || version != "0" || !eventID.MatchString(id) || emitted.IsZero() || emitted.After(at) || account != t.Account || region != t.Region {
		return Event{}, ErrQuarantine
	}
	var page []byte
	switch {
	case t.Source == GuardDuty && source == "aws.guardduty" && kind == "GuardDuty Finding":
		page = append(append([]byte(`{"findings":[`), detail...), ']', '}')
	case t.Source == ASFF && source == "aws.securityhub" && kind == "Security Hub Findings - Imported":
		var fields map[string]json.RawMessage
		var findings []json.RawMessage
		if json.Unmarshal(detail, &fields) != nil || len(fields) != 1 || json.Unmarshal(fields["findings"], &findings) != nil || len(findings) != 1 {
			return Event{}, ErrQuarantine
		}
		page = append(append([]byte(`{"Findings":`), fields["findings"]...), '}')
	default:
		return Event{}, ErrQuarantine
	}
	batch, err := parse(t, [][]byte{page}, adapter.AWSOptions{Scope: t.Scope, RunID: runID, ObservedAt: at})
	if err != nil || len(batch.Findings) == 0 || batch.Findings[0].Evidence.ProviderUpdatedAt.After(at) {
		return Event{}, ErrQuarantine
	}
	return Event{
		Key:    awswire.Hash(t.Key(), id),
		Digest: awswire.Hash(emitted.UTC().Format(time.RFC3339Nano), batch.Findings[0].Observation.Fingerprint),
		Batch:  batch,
	}, nil
}
