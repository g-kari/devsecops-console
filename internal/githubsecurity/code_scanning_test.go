package githubsecurity

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/adapter"
	"github.com/g-kari/dependabot-alert-notice/internal/model"
)

const privateMarker = "PRIVATE-SYNTHETIC-MARKER"

type pageSourceFunc func(context.Context, string, string) (CodeScanningPage, error)

func (f pageSourceFunc) ReadCodeScanningPage(ctx context.Context, repo, cursor string) (CodeScanningPage, error) {
	return f(ctx, repo, cursor)
}

type trackedBody struct {
	io.Reader
	closed   int
	closeErr error
}

func (b *trackedBody) Close() error {
	b.closed++
	return b.closeErr
}

type failingReader struct{}

func (failingReader) Read([]byte) (int, error) { return 0, errors.New(privateMarker) }

func codeScanningOptions() adapter.CodeScanningOptions {
	return adapter.CodeScanningOptions{
		Repository: "Example/Repo",
		RunID:      "98acbbac-78a2-4f94-ad84-1e9680201921",
		ObservedAt: time.Date(2026, time.December, 8, 12, 0, 0, 0, time.UTC),
	}
}

func syntheticAlert(number int, state string) string {
	return fmt.Sprintf(`{"number":%d,"state":%q,"rule":{"id":"go/synthetic","description":%q},"tool":{"name":"TestTool"},"most_recent_instance":{"message":{"text":%q},"location":{"path":"test/example.go","start_line":1}}}`, number, state, privateMarker, privateMarker)
}

func syntheticPage(next string, alerts ...string) (CodeScanningPage, *trackedBody) {
	body := &trackedBody{Reader: strings.NewReader("[" + strings.Join(alerts, ",") + "]")}
	return CodeScanningPage{Body: body, NextCursor: next, Complete: true}, body
}

func TestCollectCodeScanningStagesExplicitStatesAndKeepsCoveragePartial(t *testing.T) {
	first, firstBody := syntheticPage("next_2", syntheticAlert(1, "open"))
	second, secondBody := syntheticPage("", syntheticAlert(2, "fixed"), syntheticAlert(3, "dismissed"))
	options := codeScanningOptions()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	requests := 0
	source := pageSourceFunc(func(receivedContext context.Context, repo, cursor string) (CodeScanningPage, error) {
		if receivedContext != ctx || repo != "example/repo" {
			t.Fatal("context or normalized repository was not preserved")
		}
		requests++
		switch {
		case requests == 1 && cursor == "":
			return first, nil
		case requests == 2 && cursor == "next_2":
			if firstBody.closed != 1 {
				t.Fatal("previous response must close before the next request")
			}
			return second, nil
		default:
			t.Fatalf("unexpected request %d", requests)
			return CodeScanningPage{}, nil
		}
	})
	snapshot, err := CollectCodeScanning(ctx, source, options)
	if err != nil {
		t.Fatal(err)
	}
	if snapshot.Pages != 2 || requests != 2 || snapshot.Repository != "example/repo" || snapshot.Coverage != model.IngestCoveragePartial || firstBody.closed != 1 || secondBody.closed != 1 {
		t.Fatal("unexpected collection scope, coverage, count, or body lifetime")
	}
	want := []model.SourceStatus{model.SourceStatusActive, model.SourceStatusResolved, model.SourceStatusSuppressed}
	if len(snapshot.Findings) != len(want) {
		t.Fatalf("found %d alerts, want %d", len(snapshot.Findings), len(want))
	}
	for i, finding := range snapshot.Findings {
		if finding.Finding.SourceStatus != want[i] || finding.Observation.IngestRunID != options.RunID || finding.Observation.SourceFindingID != fmt.Sprintf("example/repo:%d", i+1) || !finding.Observation.ObservedAt.Equal(options.ObservedAt) {
			t.Fatalf("alert %d did not preserve trusted run information and explicit lifecycle", i+1)
		}
	}
	body, err := json.Marshal(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(body), privateMarker) {
		t.Fatal("selected observations retained excluded scanner text")
	}
}

func TestCollectCodeScanningEmptyResultDoesNotClaimFullCoverage(t *testing.T) {
	source := pageSourceFunc(func(context.Context, string, string) (CodeScanningPage, error) {
		page, _ := syntheticPage("")
		return page, nil
	})
	snapshot, err := CollectCodeScanning(context.Background(), source, codeScanningOptions())
	if err != nil || snapshot == nil || snapshot.Coverage != model.IngestCoveragePartial || snapshot.Pages != 1 || len(snapshot.Findings) != 0 {
		t.Fatalf("empty result must be a successful, nonauthoritative observation: %v", err)
	}
}

func TestCollectCodeScanningInvalidScopeOrMetadataDoesNotFetch(t *testing.T) {
	source := pageSourceFunc(func(context.Context, string, string) (CodeScanningPage, error) {
		t.Fatal("invalid options invoked the page source")
		return CodeScanningPage{}, nil
	})
	for _, invalid := range []string{"example", "example/*", "example/..", "https://github.com/example/repo", "example/repo%2Fother"} {
		opts := codeScanningOptions()
		opts.Repository = invalid
		if got, err := CollectCodeScanning(context.Background(), source, opts); got != nil || err == nil {
			t.Errorf("invalid repository %q must produce no snapshot", invalid)
		}
	}
	for _, invalid := range []adapter.CodeScanningOptions{
		{Repository: "example/repo", ObservedAt: time.Now()},
		{Repository: "example/repo", RunID: "missing-observation"},
	} {
		if got, err := CollectCodeScanning(context.Background(), source, invalid); got != nil || err == nil {
			t.Errorf("invalid observation metadata %#v must produce no snapshot", invalid)
		}
	}
}

func TestCollectCodeScanningFailureDiscardsEarlierPagesAndSanitizesErrors(t *testing.T) {
	valid := "[" + syntheticAlert(2, "open") + "]"
	repeated := "[" + strings.Join([]string{syntheticAlert(2, "open"), syntheticAlert(2, "open")}, ",") + "]"
	foreign := strings.Replace(valid, `"number":2`, `"number":2,"html_url":"https://github.com/example/other/security/code-scanning/2"`, 1)
	tests := []struct {
		name, raw, next, reason string
		incomplete, noBody      bool
		sourceErr, closeErr     error
		readFails               bool
	}{
		{name: "permission", raw: valid, sourceErr: errors.New("403 " + privateMarker), reason: "unavailable"},
		{name: "rate limit", raw: valid, sourceErr: errors.New("429 " + privateMarker), reason: "unavailable"},
		{name: "partial metadata", raw: valid, incomplete: true, reason: "incomplete"},
		{name: "missing body", noBody: true, reason: "unavailable"},
		{name: "read interrupted", raw: valid, readFails: true, reason: "cannot read complete"},
		{name: "close failed", raw: valid, closeErr: errors.New(privateMarker), reason: "cannot read complete"},
		{name: "truncated array", raw: valid[:len(valid)-1], reason: "alert array"},
		{name: "invalid UTF-8", raw: strings.Replace(valid, privateMarker, string([]byte{0xff}), 1), reason: "invalid or oversized JSON"},
		{name: "null is not an array", raw: "null", reason: "alert array"},
		{name: "foreign repository", raw: foreign, reason: "does not match"},
		{name: "unknown lifecycle", raw: "[" + syntheticAlert(2, privateMarker) + "]", reason: "unsupported alert state"},
		{name: "URL cursor", raw: valid, next: "https://example.invalid/" + privateMarker, reason: "incomplete"},
		{name: "oversize cursor", raw: valid, next: strings.Repeat("x", maxCodeScanningCursorSize+1), reason: "incomplete"},
		{name: "cursor cycle", raw: valid, next: "next_2", reason: "repeated continuation"},
		{name: "duplicated in page", raw: repeated, reason: "duplicate page alert"},
		{name: "duplicated across pages", raw: "[" + syntheticAlert(1, "open") + "]", reason: "overlapping alert"},
		{name: "conflict across pages", raw: "[" + syntheticAlert(1, "fixed") + "]", reason: "overlapping alert"},
		{name: "empty later page", raw: "[]", reason: "empty paginated response"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			calls := 0
			first, firstBody := syntheticPage("next_2", syntheticAlert(1, "open"))
			body := &trackedBody{Reader: strings.NewReader(tt.raw), closeErr: tt.closeErr}
			if tt.readFails {
				body.Reader = io.MultiReader(strings.NewReader(tt.raw), failingReader{})
			}
			page := CodeScanningPage{Body: body, NextCursor: tt.next, Complete: !tt.incomplete}
			if tt.noBody {
				page.Body = nil
			}
			source := pageSourceFunc(func(context.Context, string, string) (CodeScanningPage, error) {
				calls++
				if calls == 1 {
					return first, nil
				}
				return page, tt.sourceErr
			})
			snapshot, err := CollectCodeScanning(context.Background(), source, codeScanningOptions())
			if snapshot != nil || err == nil || !strings.Contains(err.Error(), tt.reason) || strings.Contains(err.Error(), privateMarker) {
				t.Fatalf("expected no snapshot and a sanitized %q error, got %v", tt.reason, err)
			}
			if calls != 2 || firstBody.closed != 1 || (!tt.noBody && body.closed != 1) {
				t.Fatal("unexpected retry or unclosed body")
			}
		})
	}
}

func TestCollectCodeScanningCancellationStopsWithoutSnapshot(t *testing.T) {
	for _, beforeRequest := range []bool{true, false} {
		t.Run(fmt.Sprint("beforeRequest=", beforeRequest), func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			first, body := syntheticPage("next_2", syntheticAlert(1, "open"))
			calls := 0
			source := pageSourceFunc(func(context.Context, string, string) (CodeScanningPage, error) {
				calls++
				cancel()
				return first, nil
			})
			wantCalls := 1
			if beforeRequest {
				cancel()
				wantCalls = 0
			}
			got, err := CollectCodeScanning(ctx, source, codeScanningOptions())
			if got != nil || !errors.Is(err, context.Canceled) || calls != wantCalls || body.closed != wantCalls {
				t.Fatalf("cancellation must release the body without fetching further: %v, calls=%d, closes=%d", err, calls, body.closed)
			}
		})
	}
}

func TestCollectCodeScanningBoundsRequestsAndDecodedBody(t *testing.T) {
	for _, test := range []struct {
		name, reason string
		wantCalls    int
		page         func(int) CodeScanningPage
	}{
		{
			name: "page count", reason: "page limit", wantCalls: maxCodeScanningPages,
			page: func(n int) CodeScanningPage {
				page, _ := syntheticPage(fmt.Sprint(n+1), syntheticAlert(n, "open"))
				return page
			},
		},
		{
			name: "alert count", reason: "alert limit", wantCalls: 1,
			page: func(_ int) CodeScanningPage {
				items := make([]string, maxCodeScanningPageAlerts+1)
				for i := range items {
					items[i] = syntheticAlert(i+1, "open")
				}
				page, _ := syntheticPage("", items...)
				return page
			},
		},
		{
			name: "page bytes", reason: "byte limit", wantCalls: 1,
			page: func(_ int) CodeScanningPage {
				oversized := "[]" + strings.Repeat(" ", maxCodeScanningPageBytes-1)
				return CodeScanningPage{Body: io.NopCloser(strings.NewReader(oversized)), Complete: true}
			},
		},
		{
			name: "aggregate bytes", reason: "byte limit", wantCalls: maxCodeScanningTotalBytes / maxCodeScanningPageBytes,
			page: func(n int) CodeScanningPage {
				rows := "[" + syntheticAlert(n, "open") + "]"
				padded := rows + strings.Repeat(" ", maxCodeScanningPageBytes-len(rows))
				return CodeScanningPage{Body: io.NopCloser(strings.NewReader(padded)), NextCursor: fmt.Sprint(n + 1), Complete: true}
			},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			calls := 0
			source := pageSourceFunc(func(context.Context, string, string) (CodeScanningPage, error) {
				calls++
				return test.page(calls), nil
			})
			got, err := CollectCodeScanning(context.Background(), source, codeScanningOptions())
			if got != nil || err == nil || !strings.Contains(err.Error(), test.reason) || calls != test.wantCalls {
				t.Fatalf("expected no snapshot, %q and %d calls; got %v and %d calls", test.reason, test.wantCalls, err, calls)
			}
		})
	}
}
