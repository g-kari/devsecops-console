// Package awscollect validates synthetic read-only AWS windows and events.
// It has no transport, credential provider or service discovery.
package awscollect

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/adapter"
	"github.com/g-kari/dependabot-alert-notice/internal/awswire"
)

// Supported sources have distinct cursors even for the same regional asset.
const (
	ASFF      = "aws_securityhub_asff"
	OCSF      = "aws_securityhub_ocsf"
	GuardDuty = "aws_guardduty"
	Interval  = 15 * time.Minute
)

var (
	// ErrRateLimited requests a retry at the next scheduled check.
	ErrRateLimited = errors.New("AWS read rate limited")
	// ErrRead deliberately excludes the injected provider's error body.
	ErrRead = errors.New("AWS read failed")
	// ErrIncomplete is a retryable gap, including an unconfirmed empty page.
	ErrIncomplete = errors.New("incomplete AWS window")
	// ErrQuarantine rejects an invalid delivery without echoing its contents.
	ErrQuarantine = errors.New("invalid or conflicting AWS evidence")
)

// Target is supplied by the caller, never inferred from a response or event.
type Target struct {
	awswire.Scope
	Source     string
	DetectorID string
}

// Valid checks the explicitly selected source and detector.
func (t Target) Valid() bool {
	if !t.Scope.Valid() || len(t.Region) > 64 {
		return false
	}
	switch t.Source {
	case ASFF, OCSF:
		return t.DetectorID == ""
	case GuardDuty:
		return awswire.ValidGuardDutyID(t.DetectorID)
	}
	return false
}

// Key separates checkpoint domains without retaining a detector ID.
func (t Target) Key() string {
	key := strings.Join([]string{t.Source, t.Partition, t.Account, t.Region}, "/")
	if t.DetectorID != "" {
		key += "/" + t.DetectorKey(t.DetectorID)
	}
	return key
}

// Request asks for an inclusive reconciliation window. A zero From requires
// an initial snapshot. Readers must include late arrivals and current records
// regardless of provider update time. Token is only valid inside this window.
type Request struct {
	Target        Target
	From, Through time.Time
	Token         string
}

// Page echoes the exact request. Complete attests to the whole window only on
// its final page. GuardDuty uses a separate listing token because its detail
// response has none. Security Hub carries NextToken in the body itself.
type Page struct {
	Request   Request
	Body      []byte
	ListToken string
	Complete  bool
}

// Reader exposes only an existing finding listing, with no mutation methods.
type Reader interface {
	ReadPage(context.Context, Request) (Page, error)
}

func parse(t Target, pages [][]byte, opts adapter.AWSOptions) (adapter.AWSBatch, error) {
	switch t.Source {
	case ASFF:
		return adapter.ParseASFF(pages, opts)
	case OCSF:
		return adapter.ParseOCSF(pages, opts)
	case GuardDuty:
		return adapter.ParseGuardDuty(pages, opts, t.DetectorID)
	default:
		return adapter.AWSBatch{}, ErrQuarantine
	}
}

// Fetch buffers one bounded window. There is no publishable prefix on error.
// A restart re-reads from the durable From, never from a transient page token.
func Fetch(ctx context.Context, api Reader, req Request, runID string) (adapter.AWSBatch, int, error) {
	if api == nil || !req.Target.Valid() || req.Token != "" || req.Through.IsZero() || !req.From.Before(req.Through) {
		return adapter.AWSBatch{}, 0, ErrQuarantine
	}
	opts := adapter.AWSOptions{Scope: req.Target.Scope, RunID: runID, ObservedAt: req.Through}
	var pages [][]byte
	seen := map[string]bool{}
	size := 0
	for len(pages) < 16 {
		if err := ctx.Err(); err != nil {
			return adapter.AWSBatch{}, len(pages), err
		}
		page, err := api.ReadPage(ctx, req)
		if ctx.Err() != nil {
			return adapter.AWSBatch{}, len(pages), ctx.Err()
		}
		if err != nil {
			switch {
			case errors.Is(err, ErrRateLimited):
				err = ErrRateLimited
			default:
				err = ErrRead
			}
			return adapter.AWSBatch{}, len(pages), err
		}
		size += len(page.Body)
		if page.Request != req || len(page.Body) > 2<<20 || size > 8<<20 {
			return adapter.AWSBatch{}, len(pages), ErrQuarantine
		}
		// Validate scope and the JSON (including duplicate keys) before following
		// any provider-controlled token. Readers may reuse their response buffer.
		batch, err := parse(req.Target, [][]byte{page.Body}, opts)
		if err != nil {
			return adapter.AWSBatch{}, len(pages), ErrQuarantine
		}
		next, ok := nextToken(page, batch.HasMore)
		if !ok || seen[next] || (next != "" && page.Complete) {
			return adapter.AWSBatch{}, len(pages), ErrQuarantine
		}
		pages = append(pages, bytes.Clone(page.Body))
		if next == "" {
			if !page.Complete {
				return adapter.AWSBatch{}, len(pages), ErrIncomplete
			}
			// Reconcile versions across pages using the same K281 conflict rules.
			if len(pages) > 1 {
				batch, err = parse(req.Target, pages, opts)
				if err != nil {
					return adapter.AWSBatch{}, len(pages), ErrQuarantine
				}
			}
			for _, v := range batch.Findings {
				if v.Evidence.ProviderUpdatedAt.After(req.Through) {
					return adapter.AWSBatch{}, len(pages), ErrQuarantine
				}
			}
			return batch, len(pages), nil
		}
		seen[next] = true
		req.Token = next
	}
	return adapter.AWSBatch{}, len(pages), ErrIncomplete
}

func nextToken(p Page, hasMore bool) (string, bool) {
	var fields map[string]json.RawMessage
	if json.Unmarshal(p.Body, &fields) != nil {
		return "", false
	}
	if p.Request.Target.Source == GuardDuty {
		t := p.ListToken
		return t, len(fields) == 1 && len(t) <= 8192 && (t == "" || strings.TrimSpace(t) != "")
	}
	// Fail closed on unexpected top-level errors or alternate cursor fields.
	delete(fields, "Findings")
	raw := fields["NextToken"]
	delete(fields, "NextToken")
	var token string
	if p.ListToken != "" || len(fields) != 0 || (raw != nil && json.Unmarshal(raw, &token) != nil) {
		return "", false
	}
	return token, hasMore == (token != "")
}
