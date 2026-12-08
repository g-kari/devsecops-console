// Package githubsecurity collects bounded GitHub security observations without
// owning transport credentials, persistence, or reconciliation policy.
package githubsecurity

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/g-kari/dependabot-alert-notice/internal/adapter"
	"github.com/g-kari/dependabot-alert-notice/internal/model"
)

const (
	maxCodeScanningPages      = 200
	maxCodeScanningPageBytes  = 1 << 20
	maxCodeScanningTotalBytes = 10 << 20
	maxCodeScanningPageAlerts = 100
	maxCodeScanningCursorSize = 256
)

// CodeScanningPageSource reads one GitHub Code Scanning alert page for exactly
// the supplied owner/repository. The first cursor is empty. Implementations
// must propagate ctx through the request and body, and must not interpret a
// cursor as a URL or let it override repository scope.
type CodeScanningPageSource interface {
	ReadCodeScanningPage(ctx context.Context, repository, cursor string) (CodeScanningPage, error)
}

// CodeScanningPage carries a repository alert array and pagination metadata.
// Complete requires a successful, untruncated response and verified pagination
// metadata, not just an empty NextCursor. NextCursor is empty only at the end;
// otherwise it is a URL-safe opaque token. The collector closes any Body.
type CodeScanningPage struct {
	Body       io.ReadCloser
	NextCursor string
	Complete   bool
}

// CodeScanningSnapshot contains only normalized observations for an explicitly
// scoped, successfully traversed page sequence. Coverage is always partial:
// GitHub's pagination does not prove that an unobserved alert is resolved.
type CodeScanningSnapshot struct {
	Repository string
	Coverage   string
	Pages      int
	Findings   []model.SecurityFinding
}

// CollectCodeScanning stages one bounded repository snapshot. It returns nil
// on any failed or ambiguous page and never writes findings or reconciles
// absent alerts. Source errors and raw bodies are not returned or logged.
func CollectCodeScanning(ctx context.Context, source CodeScanningPageSource, options adapter.CodeScanningOptions) (*CodeScanningSnapshot, error) {
	if source == nil {
		return nil, errors.New("collect code scanning: page source is required")
	}
	repository, err := adapter.CodeScanningRepository(options.Repository)
	if err != nil {
		return nil, fmt.Errorf("collect code scanning: %w", err)
	}
	options.Repository = repository
	// Check observation metadata before reading any page, using the same
	// validation as the offline import rather than maintaining a second schema.
	if _, err := adapter.ParseCodeScanningJSON(strings.NewReader("[]"), options); err != nil {
		return nil, fmt.Errorf("collect code scanning: %w", err)
	}

	findings := make([]model.SecurityFinding, 0)
	seenFindings := make(map[string]struct{})
	seenCursors := make(map[string]struct{})
	cursor := ""
	remaining := maxCodeScanningTotalBytes
	for pageNumber := 1; pageNumber <= maxCodeScanningPages; pageNumber++ {
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("collect code scanning: %w", err)
		}
		raw, next, err := readCodeScanningPage(ctx, source, repository, cursor, min(remaining, maxCodeScanningPageBytes))
		if err != nil {
			return nil, fmt.Errorf("collect code scanning page %d: %w", pageNumber, err)
		}
		remaining -= len(raw)

		items, err := parseCodeScanningPage(raw, options)
		if err != nil {
			return nil, fmt.Errorf("collect code scanning page %d: %w", pageNumber, err)
		}
		if len(items) == 0 && (pageNumber > 1 || next != "") {
			return nil, fmt.Errorf("collect code scanning page %d: empty paginated response", pageNumber)
		}
		for _, item := range items {
			if _, seen := seenFindings[item.Finding.ID]; seen {
				return nil, fmt.Errorf("collect code scanning page %d: overlapping alert identity", pageNumber)
			}
			seenFindings[item.Finding.ID] = struct{}{}
			findings = append(findings, item)
		}
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("collect code scanning: %w", err)
		}
		if next == "" {
			return &CodeScanningSnapshot{Repository: repository, Coverage: model.IngestCoveragePartial, Pages: pageNumber, Findings: findings}, nil
		}
		if _, seen := seenCursors[next]; seen {
			return nil, fmt.Errorf("collect code scanning page %d: repeated continuation cursor", pageNumber)
		}
		seenCursors[next] = struct{}{}
		cursor = next
		if remaining == 0 {
			return nil, errors.New("collect code scanning: snapshot byte limit exceeded")
		}
	}
	return nil, errors.New("collect code scanning: page limit exceeded")
}

func readCodeScanningPage(ctx context.Context, source CodeScanningPageSource, repository, cursor string, limit int) ([]byte, string, error) {
	page, err := source.ReadCodeScanningPage(ctx, repository, cursor)
	if err != nil || !page.Complete || page.Body == nil || !validCursor(page.NextCursor) || ctx.Err() != nil {
		if page.Body != nil {
			_ = page.Body.Close() // No usable response; release the body only.
		}
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, "", ctxErr
		}
		// Preserve only the REST adapter's fixed classifications, never a source
		// error or an error chain that could carry provider details.
		switch err {
		case ErrCodeScanningRESTAccess, ErrCodeScanningRESTRateLimit, ErrCodeScanningRESTPagination:
			return nil, "", err
		default:
			return nil, "", errors.New("page unavailable or pagination metadata incomplete")
		}
	}
	raw, readErr := io.ReadAll(io.LimitReader(page.Body, int64(limit)+1))
	closeErr := page.Body.Close()
	if ctxErr := ctx.Err(); ctxErr != nil {
		return nil, "", ctxErr
	}
	if readErr != nil || closeErr != nil {
		return nil, "", errors.New("cannot read complete page body")
	}
	if len(raw) > limit {
		return nil, "", errors.New("page or snapshot byte limit exceeded")
	}
	return raw, page.NextCursor, nil
}

func validCursor(cursor string) bool {
	if len(cursor) > maxCodeScanningCursorSize {
		return false
	}
	for _, c := range cursor {
		if c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '-' || c == '_' {
			continue
		}
		return false
	}
	return true
}

func parseCodeScanningPage(raw []byte, options adapter.CodeScanningOptions) ([]model.SecurityFinding, error) {
	// Count the raw rows first: the offline parser intentionally deduplicates
	// equivalent rows, but a duplicate in a live page sequence can mask a gap.
	var rows []json.RawMessage
	if err := json.Unmarshal(raw, &rows); err != nil || rows == nil {
		return nil, errors.New("bounded flat alert array is required")
	}
	if len(rows) > maxCodeScanningPageAlerts {
		return nil, errors.New("page alert limit exceeded")
	}
	items, err := adapter.ParseCodeScanningJSON(bytes.NewReader(raw), options)
	if err != nil {
		return nil, fmt.Errorf("invalid page findings: %w", err)
	}
	if len(items) != len(rows) {
		return nil, errors.New("duplicate page alert identity")
	}
	return items, nil
}
