package githubsecurity

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/g-kari/dependabot-alert-notice/internal/adapter"
)

const (
	codeScanningRESTHost     = "api.github.com"
	codeScanningRESTVersion  = "2026-03-10"
	maxCodeScanningLinkBytes = 4096
)

// ErrCodeScanningRESTScope rejects a missing transport, wrong repository or invalid page.
var ErrCodeScanningRESTScope = errors.New("invalid code scanning REST scope or page")

// ErrCodeScanningRESTAccess does not distinguish an inaccessible repository from one not found.
var ErrCodeScanningRESTAccess = errors.New("code scanning REST access unavailable")

// ErrCodeScanningRESTRateLimit marks a response proven to be rate-limited. No retry occurs.
var ErrCodeScanningRESTRateLimit = errors.New("code scanning REST rate limited")

// ErrCodeScanningRESTResponse rejects failed transport and unsupported statuses without raw diagnostics.
var ErrCodeScanningRESTResponse = errors.New("code scanning REST response unavailable")

// ErrCodeScanningRESTPagination rejects incomplete or ambiguous pagination evidence.
var ErrCodeScanningRESTPagination = errors.New("code scanning REST pagination unverified")

// CodeScanningRESTRead is an injected, context-bound GET. No default transport
// exists. A future implementation must not follow redirects or retry, must use
// the same authorized operation context, and must preserve status and headers.
type CodeScanningRESTRead func(*http.Request) (CodeScanningRESTResponse, error)

// CodeScanningRESTResponse is the injected response envelope. MetadataComplete
// affirms that status and all canonical HTTP headers (including any Link) were
// actually read. Omitting metadata or leaking body errors is not a terminal page.
type CodeScanningRESTResponse struct {
	StatusCode       int
	Header           http.Header
	MetadataComplete bool
	Body             io.ReadCloser
}

type codeScanningRESTPages struct {
	repository string
	read       CodeScanningRESTRead
}

// NewCodeScanningRESTPages binds one explicit GitHub.com repository to an
// injected read function. It opens no connection and acquires no credentials.
// It supports only the documented numeric page mode, never an arbitrary URL.
func NewCodeScanningRESTPages(repository string, read CodeScanningRESTRead) (CodeScanningPageSource, error) {
	scope, err := adapter.CodeScanningRepository(repository)
	if err != nil || read == nil {
		return nil, ErrCodeScanningRESTScope
	}
	return codeScanningRESTPages{repository: scope, read: read}, nil
}

func (source codeScanningRESTPages) ReadCodeScanningPage(ctx context.Context, repo, cursor string) (CodeScanningPage, error) {
	page := 1
	if cursor != "" {
		number, ok := positiveRESTPage(cursor)
		if !ok || number < 2 || number > maxCodeScanningPages {
			return CodeScanningPage{}, ErrCodeScanningRESTScope
		}
		page = number
	}
	scope, err := adapter.CodeScanningRepository(repo)
	if err != nil || scope != source.repository {
		return CodeScanningPage{}, ErrCodeScanningRESTScope
	}
	if err := ctx.Err(); err != nil {
		return CodeScanningPage{}, err
	}
	path := "/repos/" + scope + "/code-scanning/alerts"
	address := url.URL{Scheme: "https", Host: codeScanningRESTHost, Path: path, RawQuery: fmt.Sprintf("page=%d&per_page=%d", page, maxCodeScanningPageAlerts)}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, address.String(), nil)
	if err != nil {
		return CodeScanningPage{}, ErrCodeScanningRESTScope
	}
	request.Header.Set("Accept", "application/vnd.github+json")
	request.Header.Set("X-GitHub-Api-Version", codeScanningRESTVersion)

	response, err := source.read(request)
	keptBody := false
	defer func() {
		if !keptBody && response.Body != nil {
			_ = response.Body.Close() // Ignore cleanup error because response is already rejected.
		}
	}()
	if ctxErr := ctx.Err(); ctxErr != nil {
		return CodeScanningPage{}, ctxErr
	}
	if err != nil {
		return CodeScanningPage{}, ErrCodeScanningRESTResponse
	}
	switch response.StatusCode {
	case http.StatusOK:
		if !response.MetadataComplete || response.Body == nil {
			return CodeScanningPage{}, ErrCodeScanningRESTPagination
		}
	case http.StatusTooManyRequests:
		return CodeScanningPage{}, ErrCodeScanningRESTRateLimit
	case http.StatusForbidden:
		if response.MetadataComplete && (response.Header.Get("X-RateLimit-Remaining") == "0" || response.Header.Get("Retry-After") != "") {
			return CodeScanningPage{}, ErrCodeScanningRESTRateLimit
		}
		return CodeScanningPage{}, ErrCodeScanningRESTAccess
	case http.StatusUnauthorized, http.StatusNotFound:
		return CodeScanningPage{}, ErrCodeScanningRESTAccess
	default:
		return CodeScanningPage{}, ErrCodeScanningRESTResponse
	}
	next, err := codeScanningNextPage(response.Header.Values("Link"), path, page)
	if err != nil {
		return CodeScanningPage{}, err
	}
	keptBody = true
	return CodeScanningPage{Body: response.Body, NextCursor: next, Complete: true}, nil
}

var codeScanningLink = regexp.MustCompile(`^<([^<>[:space:],]+)>;[ \t]*rel="(next|prev|first|last)"$`)

// Rebuild requests using a numeric cursor. Link URLs are never followed, and a
// repository-ID route, a cursor-mode query or a different scope is not accepted
// without a new verified routing contract.
func codeScanningNextPage(headers []string, path string, current int) (string, error) {
	pages := map[string]int{}
	bytesLeft := maxCodeScanningLinkBytes
	for _, value := range headers {
		if len(value) > bytesLeft || strings.ContainsAny(value, "\r\n") {
			return "", ErrCodeScanningRESTPagination
		}
		bytesLeft -= len(value)
		for _, segment := range strings.Split(value, ",") {
			fields := codeScanningLink.FindStringSubmatch(strings.TrimSpace(segment))
			if fields == nil || pages[fields[2]] != 0 {
				return "", ErrCodeScanningRESTPagination
			}
			target, err := url.Parse(fields[1])
			if err != nil || target.Scheme != "https" || target.Host != codeScanningRESTHost || target.User != nil ||
				!strings.EqualFold(target.EscapedPath(), path) || strings.Contains(fields[1], "#") {
				return "", ErrCodeScanningRESTPagination
			}
			query, err := url.ParseQuery(target.RawQuery)
			if err != nil || len(query) != 2 || len(query["page"]) != 1 || len(query["per_page"]) != 1 || query.Get("per_page") != strconv.Itoa(maxCodeScanningPageAlerts) {
				return "", ErrCodeScanningRESTPagination
			}
			n, ok := positiveRESTPage(query.Get("page"))
			if !ok {
				return "", ErrCodeScanningRESTPagination
			}
			pages[fields[2]] = n
		}
	}
	next, prev, first, last := pages["next"], pages["prev"], pages["first"], pages["last"]
	switch {
	case next != 0 && next != current+1, prev != 0 && prev != current-1, first != 0 && first != 1,
		last != 0 && last < current, next != 0 && last == current, next == 0 && last > current:
		return "", ErrCodeScanningRESTPagination
	case next != 0:
		return strconv.Itoa(next), nil
	default:
		return "", nil
	}
}

func positiveRESTPage(value string) (int, bool) {
	n, err := strconv.ParseInt(value, 10, 32)
	return int(n), err == nil && n > 0 && strconv.FormatInt(n, 10) == value
}
