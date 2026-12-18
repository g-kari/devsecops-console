package githubsecurity

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/config"
	"github.com/g-kari/dependabot-alert-notice/internal/model"
	"github.com/g-kari/dependabot-alert-notice/internal/store"
)

var pollTarget = config.Target{Owner: "Example", Repo: "Repo"}
var pollPrincipal = Principal{InstallationID: 123}

func codePoller(t *testing.T, db *store.Store, read CodeRead) *Poller {
	t.Helper()
	p, err := NewCodeScanningPoller(pollTarget, pollPrincipal, read, db)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestPollBackfillsFromFirstPageAndCommitsOnlyAfterLastPage(t *testing.T) {
	ctx := context.Background()
	db := store.New()
	t.Cleanup(func() { _ = db.Close() })
	at := codeScanningOptions().ObservedAt
	step := 0
	read := func(ctx context.Context, scope Scope, cursor string) (CodeScanningPage, ReadStatus, error) {
		if scope != (Scope{Principal: pollPrincipal, Repository: "example/repo"}) {
			t.Fatalf("unexpected scope %+v", scope)
		}
		if _, ok := ctx.Deadline(); !ok {
			t.Fatal("missing deadline")
		}
		status := ReadStatus{Scope: scope, StatusCode: http.StatusOK}
		var page CodeScanningPage
		switch {
		case step == 0 && cursor == "":
			page, _ = syntheticPage("", syntheticAlert(1, "open"))
		case step == 1 && cursor == "":
			page, _ = syntheticPage("more", syntheticAlert(1, "fixed"))
		case step == 1 && cursor == "more":
			status.StatusCode = http.StatusForbidden
		case step == 2 && cursor == "":
			page, _ = syntheticPage("more", syntheticAlert(2, "open"))
		case step == 2 && cursor == "more":
			page, _ = syntheticPage("", syntheticAlert(3, "open"))
		case step == 3 && cursor == "":
			page, _ = syntheticPage("")
		case step == 4 && cursor == "":
			page, _ = syntheticPage("", syntheticAlert(1, "fixed"))
		default:
			t.Fatalf("unexpected step %d cursor %q", step, cursor)
		}
		return page, status, nil
	}
	p := codePoller(t, db, read)
	for step = 0; step <= 4; step++ {
		result, err := p.Poll(ctx, at.Add(time.Duration(step)*time.Hour))
		if step == 1 {
			if !errors.Is(err, ErrPollAccess) {
				t.Fatalf("second page denial: %v", err)
			}
		} else if err != nil || result.Replay {
			t.Fatalf("step %d result=%+v err=%v", step, result, err)
		}
		findings, err := db.QueryFindings(ctx)
		want := []int{1, 1, 3, 3, 3}[step]
		if err != nil || len(findings) != want {
			t.Fatalf("step %d findings=%d want=%d err=%v", step, len(findings), want, err)
		}
		resolved := 0
		for _, f := range findings {
			if f.SourceStatus == model.SourceStatusResolved {
				resolved++
			}
		}
		if (step < 4 && resolved != 0) || (step == 4 && resolved != 1) {
			t.Fatalf("unexpected closure at step %d: %d resolved", step, resolved)
		}
	}
	step = 4
	restarted := codePoller(t, db, read)
	result, err := restarted.Poll(ctx, at.Add(4*time.Hour))
	if err != nil || !result.Replay {
		t.Fatalf("restart replay=%+v err=%v", result, err)
	}
	step = 0
	if _, err := restarted.Poll(ctx, at.Add(4*time.Hour)); !errors.Is(err, store.ErrIngestConflict) {
		t.Fatalf("changed replay: %v", err)
	}
	runs, err := db.QueryIngestRuns(ctx)
	if err != nil || len(runs) != 4 {
		t.Fatalf("runs=%d want=4 err=%v", len(runs), err)
	}
	for _, run := range runs {
		if run.Coverage != model.IngestCoveragePartial || run.Scope != "example/repo" || strings.Contains(run.Cursor, privateMarker) {
			t.Fatal("unexpected receipt")
		}
	}
}

func TestPollRateLimitRetriesAreBoundedAndKeepOriginalCursor(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		db := store.New()
		defer func() { _ = db.Close() }()
		start := time.Now()
		calls := 0
		p := codePoller(t, db, func(_ context.Context, scope Scope, cursor string) (CodeScanningPage, ReadStatus, error) {
			calls++
			if calls == 1 && cursor == "" {
				page, _ := syntheticPage("more", syntheticAlert(1, "fixed"))
				return page, ReadStatus{Scope: scope, StatusCode: http.StatusOK}, nil
			}
			if cursor != "more" {
				t.Fatalf("retry changed cursor %q", cursor)
			}
			return CodeScanningPage{}, ReadStatus{Scope: scope, StatusCode: http.StatusTooManyRequests, RetryAfter: "7"}, nil
		})
		if _, err := p.Poll(t.Context(), start); !errors.Is(err, ErrPollRateLimit) || calls != 4 || time.Since(start) != 14*time.Second {
			t.Fatalf("calls=%d elapsed=%v err=%v", calls, time.Since(start), err)
		}
		if _, err := p.Poll(t.Context(), time.Now()); !errors.Is(err, ErrPollRateLimit) || calls != 4 {
			t.Fatalf("cooldown bypassed: calls=%d err=%v", calls, err)
		}
		runs, err := db.QueryIngestRuns(t.Context())
		if err != nil || len(runs) != 0 {
			t.Fatalf("failed attempt persisted: %d runs err=%v", len(runs), err)
		}
	})
}

func TestPollHonorsQuotaExhaustedBySuccessfulPage(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		db := store.New()
		defer func() { _ = db.Close() }()
		start := time.Now()
		var first *trackedBody
		p := codePoller(t, db, func(_ context.Context, scope Scope, cursor string) (CodeScanningPage, ReadStatus, error) {
			status := ReadStatus{Scope: scope, StatusCode: http.StatusOK}
			if cursor == "" {
				status.RateLimitRemaining = "0"
				status.RateLimitReset = strconv.FormatInt(start.Add(11*time.Second).Unix(), 10)
				page, body := syntheticPage("next", syntheticAlert(1, "open"))
				first = body
				return page, status, nil
			}
			if cursor != "next" || time.Since(start) != 11*time.Second || first.closed != 1 {
				t.Fatalf("cursor=%q elapsed=%v closed=%d", cursor, time.Since(start), first.closed)
			}
			page, _ := syntheticPage("", syntheticAlert(2, "open"))
			return page, status, nil
		})
		if result, err := p.Poll(t.Context(), start); err != nil || result.Findings != 2 {
			t.Fatalf("result=%+v err=%v", result, err)
		}
	})
}

func TestPollRejectsInvalidBindingsBeforeReading(t *testing.T) {
	db := store.New()
	t.Cleanup(func() { _ = db.Close() })
	read := func(context.Context, Scope, string) (CodeScanningPage, ReadStatus, error) {
		t.Fatal("invalid job reached reader")
		return CodeScanningPage{}, ReadStatus{}, nil
	}
	for _, tc := range []struct {
		target    config.Target
		principal Principal
	}{
		{config.Target{Owner: "example"}, pollPrincipal},
		{config.Target{Owner: "example", Repo: "*"}, pollPrincipal},
		{config.Target{Owner: "example", Repo: "Repo", Excludes: []string{" repo "}}, pollPrincipal},
		{config.Target{Owner: "example", Repo: "../repo"}, pollPrincipal},
		{pollTarget, Principal{}},
		{pollTarget, Principal{UserID: -1}},
		{pollTarget, Principal{UserID: 1, InstallationID: 2}},
	} {
		if p, err := NewCodeScanningPoller(tc.target, tc.principal, read, db); p != nil || !errors.Is(err, ErrPollScope) {
			t.Fatalf("accepted invalid binding %+v: %v", tc, err)
		}
	}
	p := codePoller(t, db, read)
	if _, err := p.Poll(t.Context(), time.Time{}); err == nil {
		t.Fatal("missing observation time accepted")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := p.Poll(ctx, time.Now()); !errors.Is(err, context.Canceled) {
		t.Fatalf("pre-canceled: %v", err)
	}
}

func TestPollRejectsAmbiguousSecondPageWithoutChangingExistingRecord(t *testing.T) {
	db := store.New()
	t.Cleanup(func() { _ = db.Close() })
	at := codeScanningOptions().ObservedAt
	seed := codePoller(t, db, func(_ context.Context, scope Scope, _ string) (CodeScanningPage, ReadStatus, error) {
		page, _ := syntheticPage("", syntheticAlert(1, "open"))
		return page, ReadStatus{Scope: scope, StatusCode: http.StatusOK}, nil
	})
	if _, err := seed.Poll(t.Context(), at); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		want error
	}{
		{"changed principal", ErrPollScope},
		{"changed repository", ErrPollScope},
		{"incomplete", nil},
		{"partial content", ErrPollRead},
		{"duplicate alert", nil},
		{"cursor cycle", nil},
		{"source failure", ErrPollRead},
		{"rate limit", ErrPollRateLimit},
		{"denied", ErrPollAccess},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			var rejected *trackedBody
			p := codePoller(t, db, func(_ context.Context, scope Scope, cursor string) (CodeScanningPage, ReadStatus, error) {
				calls++
				status := ReadStatus{Scope: scope, StatusCode: http.StatusOK}
				if cursor == "" {
					page, _ := syntheticPage("next", syntheticAlert(1, "fixed"))
					return page, status, nil
				}
				page, body := syntheticPage("", syntheticAlert(2, "open"))
				rejected = body
				switch tc.name {
				case "changed principal":
					status.Scope.Principal = Principal{UserID: 123}
				case "changed repository":
					status.Scope.Repository = "example/other"
				case "incomplete":
					page.Complete = false
				case "partial content":
					status.StatusCode = http.StatusPartialContent
				case "duplicate alert":
					body.Reader = strings.NewReader("[" + syntheticAlert(1, "open") + "]")
				case "cursor cycle":
					page.NextCursor = "next"
				case "source failure":
					return page, status, errors.New(privateMarker)
				case "rate limit":
					status.StatusCode, status.RetryAfter = http.StatusTooManyRequests, "3700"
				case "denied":
					status.StatusCode = http.StatusForbidden
				}
				return page, status, nil
			})
			_, err := p.Poll(t.Context(), at.Add(time.Hour))
			if err == nil || tc.want != nil && !errors.Is(err, tc.want) || strings.Contains(err.Error(), privateMarker) || calls != 2 || rejected.closed != 1 {
				t.Fatalf("calls=%d want=2 err=%v want=%v", calls, err, tc.want)
			}
			findings, err := db.QueryFindings(t.Context())
			if err != nil || len(findings) != 1 || findings[0].SourceStatus != model.SourceStatusActive || !findings[0].LastSeen.Equal(at) {
				t.Fatalf("existing finding changed: %+v err=%v", findings, err)
			}
			runs, err := db.QueryIngestRuns(t.Context())
			if err != nil || len(runs) != 1 {
				t.Fatalf("runs=%d want=1 err=%v", len(runs), err)
			}
		})
	}
}

func TestRunRecoversAfterCooldownAndRetriesTransientErrors(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		db := store.New()
		defer func() { _ = db.Close() }()
		start := time.Now()
		calls := 0
		p := codePoller(t, db, func(_ context.Context, scope Scope, cursor string) (CodeScanningPage, ReadStatus, error) {
			calls++
			if cursor != "" {
				t.Fatal("next pass did not start at page one")
			}
			status := ReadStatus{Scope: scope, StatusCode: http.StatusOK}
			switch calls {
			case 1:
				status.StatusCode, status.RateLimitRemaining = http.StatusForbidden, "0"
				status.RateLimitReset = strconv.FormatInt(start.Add(3*time.Minute).Unix(), 10)
			case 2:
				status.StatusCode = http.StatusBadGateway
			case 3:
				status.StatusCode = http.StatusForbidden
				status.RetryAfter = time.Now().Add(6 * time.Second).UTC().Format(http.TimeFormat)
			case 4:
				page, _ := syntheticPage("", syntheticAlert(2, "open"))
				return page, status, nil
			default:
				t.Fatal("unexpected retry")
			}
			return CodeScanningPage{}, status, nil
		})
		reports := 0
		err := p.Run(t.Context(), time.Minute, func(result store.ImportResult, err error) {
			reports++
			if reports == 1 {
				if !errors.Is(err, ErrPollRateLimit) || calls != 1 {
					t.Fatalf("first pass calls=%d err=%v", calls, err)
				}
				return
			}
			if err != nil || result.Findings != 1 || time.Since(start) != 187*time.Second {
				t.Fatalf("recovery result=%+v elapsed=%v err=%v", result, time.Since(start), err)
			}
			p.Stop()
		})
		if !errors.Is(err, context.Canceled) || reports != 2 || calls != 4 {
			t.Fatalf("run reports=%d calls=%d err=%v", reports, calls, err)
		}
	})
}

func TestPollRetirementCancelsRetryAndRejectsConcurrentOrStaleJobs(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		db := store.New()
		defer func() { _ = db.Close() }()
		calls := 0
		p := codePoller(t, db, func(_ context.Context, scope Scope, _ string) (CodeScanningPage, ReadStatus, error) {
			calls++
			return CodeScanningPage{}, ReadStatus{Scope: scope, StatusCode: http.StatusTooManyRequests, RetryAfter: "15"}, nil
		})
		done := make(chan error, 1)
		go func() {
			_, err := p.Poll(t.Context(), time.Now())
			done <- err
		}()
		synctest.Wait()
		if _, err := p.Poll(t.Context(), time.Now()); !errors.Is(err, ErrPollBusy) {
			t.Fatalf("overlapping poll: %v", err)
		}
		p.Stop()
		if err := <-done; !errors.Is(err, context.Canceled) || calls != 1 {
			t.Fatalf("retired job: calls=%d err=%v", calls, err)
		}
		if _, err := p.Poll(t.Context(), time.Now()); !errors.Is(err, ErrPollScope) {
			t.Fatalf("retired scope reused: %v", err)
		}
	})
}

func TestPollTimeoutOrRetirementDuringReadDiscardsLateSuccess(t *testing.T) {
	for _, stop := range []bool{true, false} {
		synctest.Test(t, func(t *testing.T) {
			db := store.New()
			defer func() { _ = db.Close() }()
			var p *Poller
			var body *trackedBody
			p = codePoller(t, db, func(ctx context.Context, scope Scope, _ string) (CodeScanningPage, ReadStatus, error) {
				if stop {
					p.Stop()
				}
				<-ctx.Done()
				page, late := syntheticPage("", syntheticAlert(1, "fixed"))
				body = late
				return page, ReadStatus{Scope: scope, StatusCode: http.StatusOK}, nil
			})
			want := context.DeadlineExceeded
			if stop {
				want = context.Canceled
			}
			if _, err := p.Poll(t.Context(), time.Now()); !errors.Is(err, want) || body.closed != 1 {
				t.Fatalf("stop=%v err=%v want=%v", stop, err, want)
			}
			runs, err := db.QueryIngestRuns(t.Context())
			if err != nil || len(runs) != 0 {
				t.Fatalf("late result committed: %d runs err=%v", len(runs), err)
			}
		})
	}
}

func TestSecretPollUsesMetadataOnlyAndKeepsExplicitStatesSourceScoped(t *testing.T) {
	db := store.New()
	t.Cleanup(func() { _ = db.Close() })
	at := codeScanningOptions().ObservedAt
	principal := Principal{UserID: 12}
	code, err := NewCodeScanningPoller(pollTarget, principal, func(_ context.Context, scope Scope, _ string) (CodeScanningPage, ReadStatus, error) {
		page, _ := syntheticPage("", syntheticAlert(1, "open"))
		return page, ReadStatus{Scope: scope, StatusCode: http.StatusOK}, nil
	}, db)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := code.Poll(t.Context(), at); err != nil {
		t.Fatal(err)
	}
	alert := SecretAlert{Number: 1, State: "open", SecretType: "synthetic_kind"}
	next := SecretPage{
		Alerts:   []SecretAlert{{Number: 2, State: "open", SecretType: "synthetic_kind"}},
		Complete: true,
	}
	p, err := NewSecretScanningPoller(pollTarget, principal, func(_ context.Context, scope Scope, cursor string) (SecretPage, ReadStatus, error) {
		if scope.Repository != "example/repo" || scope.Principal != principal {
			t.Fatalf("unexpected metadata scope %+v", scope)
		}
		status := ReadStatus{Scope: scope, StatusCode: http.StatusOK}
		if cursor == "" {
			return SecretPage{Alerts: []SecretAlert{alert}, NextCursor: "second", Complete: true}, status, nil
		}
		if cursor != "second" {
			t.Fatalf("unexpected cursor %q", cursor)
		}
		return next, status, nil
	}, db)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := p.Poll(t.Context(), at); err != nil || got.Findings != 2 {
		t.Fatalf("initial metadata result=%+v err=%v", got, err)
	}
	alert.State, alert.Resolution = "resolved", "revoked"
	valid := next
	for _, invalid := range []SecretPage{
		{Alerts: valid.Alerts, Complete: false},
		{Complete: true},
		{Alerts: []SecretAlert{alert}, Complete: true},
		{Alerts: []SecretAlert{{Number: 2, State: "open", SecretType: privateMarker}}, Complete: true},
		{Alerts: make([]SecretAlert, maxCodeScanningPageAlerts+1), Complete: true},
	} {
		next = invalid
		if _, err := p.Poll(t.Context(), at.Add(time.Hour)); err == nil || strings.Contains(err.Error(), privateMarker) {
			t.Fatalf("invalid metadata accepted or leaked: %v", err)
		}
	}
	next = valid
	if _, err := p.Poll(t.Context(), at.Add(2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	// A late older backfill may add evidence but must not reopen a newer resolution.
	alert.State, alert.Resolution = "open", ""
	if _, err := p.Poll(t.Context(), at.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	findings, err := db.QueryFindings(t.Context())
	if err != nil || len(findings) != 3 {
		t.Fatalf("findings=%d want=3 err=%v", len(findings), err)
	}
	resolved := 0
	for _, f := range findings {
		if f.SourceStatus == model.SourceStatusResolved {
			resolved++
			if f.Category != "secret_scanning" || f.SecretResolution != "revoked" || !f.LastSeen.Equal(at.Add(2*time.Hour)) {
				t.Fatalf("misapplied resolution %+v", f)
			}
		}
	}
	runs, err := db.QueryIngestRuns(t.Context())
	if err != nil || len(runs) != 4 || resolved != 1 {
		t.Fatalf("runs=%d want=4 resolved=%d want=1 err=%v", len(runs), resolved, err)
	}
}
