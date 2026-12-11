package githubsecurity

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/g-kari/dependabot-alert-notice/internal/model"
)

const syntheticRESTPath = "/repos/example/repo/code-scanning/alerts"

func restLink(page int, relation string) string {
	return fmt.Sprintf(`<https://api.github.com%s?per_page=100&page=%d>; rel="%s"`, syntheticRESTPath, page, relation)
}

func TestCodeScanningRESTResolvesOnlyBoundRepositoryGET(t *testing.T) {
	var bodies []*trackedBody
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	source, err := NewCodeScanningRESTPages("EXAMPLE/Repo", func(req *http.Request) (CodeScanningRESTResponse, error) {
		page := len(bodies) + 1
		got, want := req.URL.String(), fmt.Sprintf("https://api.github.com%s?page=%d&per_page=100", syntheticRESTPath, page)
		if got != want || req.Method != "GET" || req.Context() != ctx || req.Body != nil ||
			req.Header.Get("Authorization") != "" || req.Header.Get("Accept") != "application/vnd.github+json" ||
			req.Header.Get("X-GitHub-Api-Version") != "2026-03-10" {
			t.Fatal("synthetic read did not receive the exact unauthenticated, context-bound GET contract")
		}
		body := &trackedBody{Reader: strings.NewReader("[" + syntheticAlert(page, "open") + "]")}
		bodies = append(bodies, body)
		reply := CodeScanningRESTResponse{StatusCode: 200, Header: make(http.Header), MetadataComplete: true, Body: body}
		switch page {
		case 1:
			reply.Header.Set("Link", restLink(2, "next")+", "+restLink(2, "last"))
		case 2:
			reply.Header.Add("Link", restLink(1, "prev"))
			reply.Header.Add("Link", restLink(1, "first"))
		default:
			t.Fatal("GET after explicit terminal page")
		}
		return reply, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	got, err := CollectCodeScanning(ctx, source, codeScanningOptions())
	if err != nil || got == nil || got.Pages != 2 || len(got.Findings) != 2 || got.Coverage != model.IngestCoveragePartial {
		t.Fatalf("injected GET contract did not produce two validated observations: %v", err)
	}
	for _, body := range bodies {
		if body.closed != 1 {
			t.Fatal("collector failed to close an accepted body exactly once")
		}
	}
}

func TestCodeScanningRESTRejectsScopeAndCursorBeforeReading(t *testing.T) {
	notCalled := func(*http.Request) (CodeScanningRESTResponse, error) {
		t.Fatal("invalid scope or cursor invoked a read")
		return CodeScanningRESTResponse{}, nil
	}
	if source, err := NewCodeScanningRESTPages("example/*", notCalled); source != nil || !errors.Is(err, ErrCodeScanningRESTScope) {
		t.Fatal("an explicit repository is required when constructing the source")
	}
	if source, err := NewCodeScanningRESTPages("example/repo", nil); source != nil || !errors.Is(err, ErrCodeScanningRESTScope) {
		t.Fatal("the source must not default to a real reader")
	}
	source, err := NewCodeScanningRESTPages("example/repo", notCalled)
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct{ repo, cursor string }{
		{"example/other", ""},
		{"example/repo", "0"},
		{"example/repo", "1"},
		{"example/repo", "02"},
		{"example/repo", "201"},
		{"example/repo", "2&state=open"},
		{"example/repo", "https://api.github.com"},
	} {
		got, err := source.ReadCodeScanningPage(context.Background(), tt.repo, tt.cursor)
		if got.Body != nil || got.Complete || !errors.Is(err, ErrCodeScanningRESTScope) {
			t.Errorf("read (%q, %q) did not fail closed", tt.repo, tt.cursor)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := source.ReadCodeScanningPage(ctx, "example/repo", ""); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled read got %v", err)
	}
}

func TestCodeScanningRESTDoesNotReadOrLeakRejectedBodies(t *testing.T) {
	for _, tt := range []struct {
		name                    string
		status                  int
		metadata                bool
		rateRemaining, delay    string
		readerError, cancelRead bool
		want                    error
	}{
		{name: "bad transport", readerError: true, want: ErrCodeScanningRESTResponse},
		{name: "canceled in reader", cancelRead: true, want: context.Canceled},
		{name: "access denied", status: 403, metadata: true, want: ErrCodeScanningRESTAccess},
		{name: "unavailable", status: 404, metadata: true, want: ErrCodeScanningRESTAccess},
		{name: "unauthorized", status: 401, metadata: true, want: ErrCodeScanningRESTAccess},
		{name: "rate header exhaustion", status: 403, metadata: true, rateRemaining: "0", want: ErrCodeScanningRESTRateLimit},
		{name: "rate retry signal", status: 403, metadata: true, delay: "60", want: ErrCodeScanningRESTRateLimit},
		{name: "rate status", status: 429, metadata: true, want: ErrCodeScanningRESTRateLimit},
		{name: "partial status", status: 206, metadata: true, want: ErrCodeScanningRESTResponse},
		{name: "redirect ignored", status: 302, metadata: true, want: ErrCodeScanningRESTResponse},
		{name: "unavailable service", status: 503, metadata: true, want: ErrCodeScanningRESTResponse},
		{name: "status but no verified headers", status: 200, want: ErrCodeScanningRESTPagination},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			body := &trackedBody{Reader: readFunction(func([]byte) (int, error) {
				t.Fatal("rejected response body was read")
				return 0, nil
			})}
			count := 0
			source, err := NewCodeScanningRESTPages("example/repo", func(*http.Request) (CodeScanningRESTResponse, error) {
				count++
				res := CodeScanningRESTResponse{StatusCode: tt.status, MetadataComplete: tt.metadata, Body: body, Header: make(http.Header)}
				res.Header.Set("X-RateLimit-Remaining", tt.rateRemaining)
				res.Header.Set("Retry-After", tt.delay)
				res.Header.Set("Location", "https://example.invalid/"+privateMarker)
				if tt.cancelRead {
					cancel()
				}
				if tt.readerError {
					return res, errors.New(privateMarker)
				}
				return res, nil
			})
			if err != nil {
				t.Fatal(err)
			}
			page, err := source.ReadCodeScanningPage(ctx, "example/repo", "")
			if !errors.Is(err, tt.want) || strings.Contains(err.Error(), privateMarker) || count != 1 || body.closed != 1 || page.Body != nil || page.Complete {
				t.Fatalf("bad response not rejected once with a sanitized error: %v, calls=%d, closes=%d", err, count, body.closed)
			}
		})
	}
}

type readFunction func([]byte) (int, error)

func (f readFunction) Read(p []byte) (int, error) { return f(p) }

func TestCodeScanningRESTRejectsAmbiguousOrOffScopeContinuation(t *testing.T) {
	link := restLink(2, "next")
	for _, tt := range []struct{ name, link string }{
		{"empty Link", ""},
		{"duplicate next", link + ", " + link},
		{"cross host", strings.Replace(link, "api.github.com", "example.invalid", 1)},
		{"other repo", strings.Replace(link, "/example/repo/", "/example/other/", 1)},
		{"different API", strings.Replace(link, "/code-scanning/", "/dependabot/", 1)},
		{"unbound repository ID", strings.Replace(link, "/repos/example/repo/", "/repositories/42/", 1)},
		{"credential in URL", strings.Replace(link, "api.github.com", privateMarker+"@api.github.com", 1)},
		{"unexpected filter", strings.Replace(link, "page=2", "page=2&state=open", 1)},
		{"duplicate page query", strings.Replace(link, "page=2", "page=2&page=3", 1)},
		{"unsupported opaque cursor", strings.Replace(link, "page=2", "after=opaque", 1)},
		{"path encoding", strings.Replace(link, "/example/repo/", "/example/%72epo/", 1)},
		{"noncanonical page", strings.Replace(link, "page=2", "page=02", 1)},
		{"skipped page", restLink(3, "next")},
		{"last without required continuation", restLink(3, "last")},
		{"contradictory last", restLink(2, "next") + ", " + restLink(1, "last")},
		{"oversize header", strings.Repeat(" ", maxCodeScanningLinkBytes+1)},
	} {
		t.Run(tt.name, func(t *testing.T) {
			body := &trackedBody{Reader: strings.NewReader("[]")}
			source, err := NewCodeScanningRESTPages("example/repo", func(*http.Request) (CodeScanningRESTResponse, error) {
				return CodeScanningRESTResponse{StatusCode: 200, Header: http.Header{"Link": {tt.link}}, MetadataComplete: true, Body: body}, nil
			})
			if err != nil {
				t.Fatal(err)
			}
			got, err := source.ReadCodeScanningPage(context.Background(), "example/repo", "")
			if got.Body != nil || got.Complete || !errors.Is(err, ErrCodeScanningRESTPagination) || strings.Contains(err.Error(), privateMarker) || body.closed != 1 {
				t.Fatalf("ambiguous Link not rejected with sanitized error: %v", err)
			}
		})
	}
}

func TestCodeScanningRESTVerifiedAbsenceOfLinkIsTerminal(t *testing.T) {
	body := &trackedBody{Reader: strings.NewReader("[]")}
	source, err := NewCodeScanningRESTPages("example/repo", func(*http.Request) (CodeScanningRESTResponse, error) {
		return CodeScanningRESTResponse{StatusCode: 200, MetadataComplete: true, Body: body}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	got, err := CollectCodeScanning(context.Background(), source, codeScanningOptions())
	if err != nil || got == nil || got.Pages != 1 || len(got.Findings) != 0 || got.Coverage != model.IngestCoveragePartial || body.closed != 1 {
		t.Fatalf("headers read without a Link must stop without claiming coverage: %v", err)
	}
}

func TestCollectCodeScanningRESTDiscardsEarlierPagesOnFailure(t *testing.T) {
	for _, tc := range []struct {
		name     string
		response CodeScanningRESTResponse
		want     error
	}{
		{"rate limit", CodeScanningRESTResponse{StatusCode: 429, MetadataComplete: true}, ErrCodeScanningRESTRateLimit},
		{"access unavailable", CodeScanningRESTResponse{StatusCode: 403, MetadataComplete: true}, ErrCodeScanningRESTAccess},
		{"unverified continuation", CodeScanningRESTResponse{StatusCode: 200}, ErrCodeScanningRESTPagination},
	} {
		t.Run(tc.name, func(t *testing.T) {
			first := &trackedBody{Reader: strings.NewReader("[" + syntheticAlert(1, "open") + "]")}
			second := &trackedBody{Reader: readFunction(func([]byte) (int, error) {
				t.Fatal("collector read a rejected second page")
				return 0, nil
			})}
			calls := 0
			source, err := NewCodeScanningRESTPages("example/repo", func(*http.Request) (CodeScanningRESTResponse, error) {
				calls++
				if calls == 1 {
					return CodeScanningRESTResponse{StatusCode: 200, Header: http.Header{"Link": {restLink(2, "next")}}, MetadataComplete: true, Body: first}, nil
				}
				if calls > 2 {
					t.Fatal("collector retried a rejected page")
				}
				reply := tc.response
				reply.Body = second
				return reply, nil
			})
			if err != nil {
				t.Fatal(err)
			}
			snapshot, err := CollectCodeScanning(context.Background(), source, codeScanningOptions())
			if snapshot != nil || !errors.Is(err, tc.want) || calls != 2 || first.closed != 1 || second.closed != 1 {
				t.Fatalf("expected no partial snapshot and classification %v, got %v (reads=%d closes=%d/%d)", tc.want, err, calls, first.closed, second.closed)
			}
		})
	}
}
