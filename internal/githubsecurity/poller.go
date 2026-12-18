package githubsecurity

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/adapter"
	"github.com/g-kari/dependabot-alert-notice/internal/config"
	"github.com/g-kari/dependabot-alert-notice/internal/model"
	"github.com/g-kari/dependabot-alert-notice/internal/store"
)

const (
	codeSource   = "github_code_scanning"
	secretSource = "github_secret_scanning"
	pollTimeout  = 5 * time.Minute
)

// ErrPollScope indicates an invalid, retired or mismatched operation context.
var ErrPollScope = errors.New("github alerts: invalid or changed scope")

// ErrPollBusy prevents two traversals on the same binding.
var ErrPollBusy = errors.New("github alerts: poll already running")

// ErrPollRead omits provider details and untrusted response data.
var ErrPollRead = errors.New("github alerts: incomplete or invalid response")

// Principal identifies exactly one already verified GitHub.com user or App
// installation. No credential selection, lookup or fallback is performed here.
type Principal struct {
	UserID         int64
	InstallationID int64
}

// Scope is fixed for the lifetime of the poller and checked on every response.
type Scope struct {
	Principal  Principal
	Repository string
}

// ReadStatus carries only verified request identity and selected rate headers.
// The reader must verify the supplied scope before reading, report the actual
// scope used, and never redirect, retry, or follow a provider-supplied URL.
type ReadStatus struct {
	Scope              Scope
	StatusCode         int
	RetryAfter         string
	RateLimitRemaining string
	RateLimitReset     string
}

// CodeRead reads one Code Scanning page, honoring ctx through body completion.
type CodeRead func(context.Context, Scope, string) (CodeScanningPage, ReadStatus, error)

// SecretAlert is the complete upstream projection. There is deliberately no
// raw response, secret, location, validity, actor or arbitrary metadata field.
type SecretAlert struct {
	Number     int64  `json:"number"`
	State      string `json:"state"`
	SecretType string `json:"secret_type"`
	Resolution string `json:"resolution,omitempty"`
}

// SecretPage requires a non-nil metadata list and verified pagination.
type SecretPage struct {
	Alerts     []SecretAlert
	NextCursor string
	Complete   bool
}

// SecretRead accepts only upstream-projected metadata for the bound scope.
type SecretRead func(context.Context, Scope, string) (SecretPage, ReadStatus, error)

// Poller serializes full passes for one repository, principal and source.
// Retire it with Stop before replacing the monitoring configuration.
type Poller struct {
	scope  Scope
	source string
	read   CodeRead
	db     *store.Store

	mu      sync.Mutex
	cancel  context.CancelFunc
	stopped bool
	retryAt time.Time // accessed only by the active traversal
}

// NewCodeScanningPoller pins the supplied Code Scanning reader to one target.
func NewCodeScanningPoller(target config.Target, principal Principal, read CodeRead, db *store.Store) (*Poller, error) {
	return newPoller(target, principal, codeSource, read, db)
}

// NewSecretScanningPoller pins a metadata-only reader to one target.
func NewSecretScanningPoller(target config.Target, principal Principal, read SecretRead, db *store.Store) (*Poller, error) {
	if read == nil {
		return nil, ErrPollScope
	}
	return newPoller(target, principal, secretSource, func(ctx context.Context, scope Scope, cursor string) (CodeScanningPage, ReadStatus, error) {
		meta, status, err := read(ctx, scope, cursor)
		if err != nil || status.StatusCode != http.StatusOK || status.Scope != scope {
			return CodeScanningPage{}, status, err
		}
		if !meta.Complete || meta.Alerts == nil || len(meta.Alerts) > maxCodeScanningPageAlerts {
			return CodeScanningPage{}, status, ErrPollRead
		}
		// Bound allocations before encoding the selected fields for the
		// existing secret-free adapter, which validates lifecycle and type.
		for _, a := range meta.Alerts {
			if len(a.SecretType) > 128 || len(a.State) > 16 || len(a.Resolution) > 32 {
				return CodeScanningPage{}, status, ErrPollRead
			}
		}
		raw, err := json.Marshal(meta.Alerts)
		if err != nil {
			return CodeScanningPage{}, status, ErrPollRead
		}
		return CodeScanningPage{Body: io.NopCloser(bytes.NewReader(raw)), Complete: true, NextCursor: meta.NextCursor}, status, nil
	}, db)
}

func newPoller(target config.Target, principal Principal, source string, read CodeRead, db *store.Store) (*Poller, error) {
	repository, err := adapter.CodeScanningRepository(target.Owner + "/" + target.Repo)
	if err != nil || target.IsExcluded(target.Repo) || read == nil || db == nil ||
		principal.UserID < 0 || principal.InstallationID < 0 || (principal.UserID == 0) == (principal.InstallationID == 0) {
		return nil, ErrPollScope
	}
	return &Poller{scope: Scope{Principal: principal, Repository: repository}, source: source, read: read, db: db}, nil
}

func (p *Poller) begin(ctx context.Context) (context.Context, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.stopped || p.read == nil || p.db == nil {
		return nil, ErrPollScope
	}
	if p.cancel != nil {
		return nil, ErrPollBusy
	}
	ctx, p.cancel = context.WithCancel(ctx)
	return ctx, nil
}

func (p *Poller) end() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.cancel()
	p.cancel = nil
}

// Stop permanently retires the binding, cancels pending reads and waits for
// any commit already in progress. No new commit can start after Stop returns.
func (p *Poller) Stop() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.stopped = true
	if p.cancel != nil {
		p.cancel()
	}
}

// Poll runs one complete pass from the first page. The trusted scheduled
// observation time identifies the run across restarts and exact replays.
func (p *Poller) Poll(ctx context.Context, at time.Time) (store.ImportResult, error) {
	ctx, err := p.begin(ctx)
	if err != nil {
		return store.ImportResult{}, err
	}
	defer p.end()
	return p.poll(ctx, at.UTC())
}

// Run starts immediately and repeats after each pass. Failed attempts are
// reported separately from empty successes. Every pass revisits all pages.
func (p *Poller) Run(ctx context.Context, interval time.Duration, report func(store.ImportResult, error)) error {
	if interval <= 0 || report == nil {
		return errors.New("github alerts: positive interval and reporter required")
	}
	ctx, err := p.begin(ctx)
	if err != nil {
		return err
	}
	defer p.end()
	for ctx.Err() == nil {
		report(p.poll(ctx, time.Now().UTC()))
		if err := waitForPoll(ctx, max(interval, time.Until(p.retryAt))); err != nil {
			return err
		}
	}
	return ctx.Err()
}

func (p *Poller) poll(parent context.Context, at time.Time) (store.ImportResult, error) {
	ctx, cancel := context.WithTimeout(parent, pollTimeout)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return store.ImportResult{}, err
	}
	if at.IsZero() || at.Year() < 1 || at.Year() > 9999 {
		return store.ImportResult{}, errors.New("github alerts: invalid observation time")
	}
	if time.Now().Before(p.retryAt) {
		return store.ImportResult{}, ErrPollRateLimit
	}
	repo := p.scope.Repository
	id := p.runID(at)
	digest := sha256.New()
	snapshot, err := collectScanningPages(ctx, repo, p.readPage, func(reader io.Reader) ([]model.SecurityFinding, error) {
		// Hash only complete input arrays, in page order. Never retain a raw
		// response, continuation token or provider error in the receipt.
		r := io.TeeReader(reader, digest)
		if p.source == secretSource {
			return adapter.ParseSecretScanningJSON(r, adapter.SecretScanningOptions{Repository: repo, RunID: id, ObservedAt: at})
		}
		return adapter.ParseCodeScanningJSON(r, adapter.CodeScanningOptions{Repository: repo, RunID: id, ObservedAt: at})
	})
	if err != nil {
		return store.ImportResult{}, fmt.Errorf("poll %s: %w", p.source, err)
	}
	run := model.IngestRun{
		ID: id, Connector: p.source, Scope: repo, StartedAt: at, FinishedAt: &at,
		Result: model.IngestResultSuccess, Coverage: model.IngestCoveragePartial,
		Cursor: fmt.Sprintf("sha256:%x", digest.Sum(nil)),
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return store.ImportResult{}, err
	}
	result, err := p.db.ImportSecurityFindings(ctx, run, snapshot.Findings)
	if errors.Is(err, store.ErrIngestConflict) {
		return store.ImportResult{}, store.ErrIngestConflict
	}
	if err != nil {
		if ctx.Err() != nil {
			return store.ImportResult{}, ctx.Err()
		}
		return store.ImportResult{}, errors.New("github alerts: cannot commit observation")
	}
	return result, nil
}

func (p *Poller) runID(at time.Time) string {
	// UUIDv8, scoped by operation identity rather than response bytes. The
	// store rejects changed content under the same observation identity.
	principal := p.scope.Principal
	key := fmt.Sprintf("github-poll-v1/%s/%d/%d/%s/%s", p.source, principal.UserID, principal.InstallationID, p.scope.Repository, at.Format(time.RFC3339Nano))
	h := sha256.Sum256([]byte(key))
	h[6], h[8] = h[6]&0x0f|0x80, h[8]&0x3f|0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", h[:4], h[4:6], h[6:8], h[8:10], h[10:16])
}
