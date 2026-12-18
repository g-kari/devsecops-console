package githubsecurity

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"time"
)

// ErrPollAccess is a non-retryable denial for the current pass.
var ErrPollAccess = errors.New("github alerts: read access unavailable")

// ErrPollRateLimit denotes an exhausted retry budget or an active cooldown.
var ErrPollRateLimit = errors.New("github alerts: rate limited")

const maxPageRetries = 2

func (p *Poller) readPage(ctx context.Context, cursor string, limit int) ([]byte, string, error) {
	// Even a successful page may consume the final request in the quota.
	// Close/validate that page before waiting to read another one.
	if delay := time.Until(p.retryAt); delay > time.Minute {
		return nil, "", ErrPollRateLimit
	} else if delay > 0 {
		if err := waitForPoll(ctx, delay); err != nil {
			return nil, "", err
		}
	}
	for attempt := 0; ; attempt++ {
		if err := ctx.Err(); err != nil {
			return nil, "", err
		}
		page, status, err := p.read(ctx, p.scope, cursor)
		if err == nil && status.Scope == p.scope && status.StatusCode == http.StatusOK {
			if status.RateLimitRemaining == "0" {
				now := time.Now()
				p.retryAt = now.Add(status.retryDelay(now, time.Second))
			}
			return readScanningPage(ctx, page, nil, limit)
		}
		if page.Body != nil {
			_ = page.Body.Close() // Rejected responses are never read.
		}
		if ctx.Err() != nil {
			return nil, "", ctx.Err()
		}
		if err != nil {
			return nil, "", ErrPollRead
		}
		if status.Scope != p.scope {
			return nil, "", ErrPollScope
		}
		now := time.Now()
		delay := time.Second << attempt
		failure := ErrPollRead
		switch status.StatusCode {
		case http.StatusForbidden:
			if status.RetryAfter == "" && status.RateLimitRemaining != "0" {
				return nil, "", ErrPollAccess
			}
			fallthrough
		case http.StatusTooManyRequests:
			failure = ErrPollRateLimit
			delay = status.retryDelay(now, delay)
			p.retryAt = now.Add(delay)
		case http.StatusUnauthorized, http.StatusNotFound:
			return nil, "", ErrPollAccess
		case http.StatusInternalServerError, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
			if status.RetryAfter != "" {
				delay = status.retryDelay(now, delay)
				p.retryAt = now.Add(delay)
			}
		default:
			return nil, "", ErrPollRead
		}
		if attempt >= maxPageRetries || delay > time.Minute {
			return nil, "", failure
		}
		if err := waitForPoll(ctx, delay); err != nil {
			return nil, "", err
		}
	}
}

// Preserve the longer of Retry-After and a known exhausted primary quota.
// Do not turn malformed or absent rate information into a tight retry loop.
func (s ReadStatus) retryDelay(now time.Time, minimum time.Duration) time.Duration {
	delay := minimum
	if s.RetryAfter != "" {
		if seconds, err := strconv.ParseUint(s.RetryAfter, 10, 32); err == nil {
			delay = max(delay, time.Duration(seconds)*time.Second)
		} else if when, err := http.ParseTime(s.RetryAfter); err == nil {
			delay = max(delay, when.Sub(now))
		} else {
			delay = time.Minute
		}
	}
	if s.RateLimitRemaining == "0" {
		if reset, err := strconv.ParseInt(s.RateLimitReset, 10, 64); err == nil && reset > now.Unix() && reset <= 253402300799 {
			return max(delay, time.Unix(reset, 0).Sub(now))
		}
	}
	if s.RetryAfter == "" {
		return time.Minute
	}
	return delay
}

func waitForPoll(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
