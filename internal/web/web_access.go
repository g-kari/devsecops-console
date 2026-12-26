package web

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"net/http"
	"path"
	"strings"
	"sync"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/findingtriage"
	"github.com/g-kari/dependabot-alert-notice/internal/store"
	"github.com/g-kari/dependabot-alert-notice/internal/webauth"
)

const webSessionCookie = "__Host-console-session"

// A transport handle alone confers no access. Only the test authority
// associates its digest with a session and trusted ingress evidence.
func newWebSessionCookie() *http.Cookie {
	return &http.Cookie{
		Name: webSessionCookie, Value: rand.Text(), Path: "/",
		Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode,
	}
}

// verifiedAccess is private, per-request evidence supplied only by the
// synthetic ingress. Neither an HTTP header nor a valid ID token proves
// current access. There is no production issuer or listener for this gate.
type verifiedAccessKey struct{}
type verifiedAccess struct {
	issuer, subject, client string
	session                 [sha256.Size]byte
	from, until             time.Time
}

// The session authority owns the immutable snapshot. Removal or replacement
// invalidates the old session. Never store a role or connector credential here.
type webSession struct {
	principal   webauth.SessionSnapshot
	mu          sync.Mutex
	csrf        string
	searchNonce string
}

func (s *webSession) token() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.csrf == "" {
		s.csrf = rand.Text()
	}
	return s.csrf
}

func (s *webSession) consume(token string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if token == "" || subtle.ConstantTimeCompare([]byte(s.csrf), []byte(token)) != 1 {
		return false
	}
	s.csrf = ""
	return true
}

type webRequestKey struct{}
type webRequest struct {
	session   *webSession
	policy    *webauth.Policy
	at        time.Time
	submitted string
	gate      webGate
	decision  webDecision
}

// Authorization and local outcomes share the same decision ID. SQLite
// writes use that ID for the event in the mutation's own transaction.
type webDecision struct {
	at            time.Time
	id            string
	actor         string
	route         string
	scope         string
	result        string
	operation     webauth.Operation
	target        string
	before, after uint64
}

type webGate struct {
	searches     *store.PrivateSearchDB // Optional offline fixture only.
	host, client string
	now          func() time.Time
	// Fetch the active generation and current grants together. Return nil
	// when the authority cannot confirm current status.
	lookup func([sha256.Size]byte) (*webSession, *webauth.Policy)
	audit  func(webDecision) error
	// Independent synthetic approval authority. Never derive approval from
	// a case record, a role, evaluator output or a posted identifier.
	exception func(id, findingID, scope string) (findingtriage.ApprovedException, error)
}

func webDigest(value string) string {
	digest := sha256.Sum256([]byte(value))
	return hex.EncodeToString(digest[:])
}

var (
	errWebChangeAccess = errors.New("web access changed")
	errWebChangeAudit  = errors.New("web change audit unavailable")
)

// Recheck after handler validation and any wait for the owning write lock.
// The synthetic authority and sink are independent of store/config locks.
func (a webRequest) checkChange(r *http.Request, scope string) (time.Time, error) {
	_, at, err := a.recheck(r, scope)
	return at, err
}

func (a webRequest) recheck(r *http.Request, scope string) (*webauth.Policy, time.Time, error) {
	e := a.decision
	current, ok := a.gate.current(r, a.gate.now())
	if !ok || current.session != a.session || scope != e.scope ||
		!current.policy.Allows(a.session.principal, scope, e.operation, current.at) {
		e.at = a.gate.now()
		e.result = "access_changed"
		if err := a.gate.audit(e); err != nil {
			return nil, time.Time{}, errWebChangeAudit
		}
		return nil, time.Time{}, errWebChangeAccess
	}
	return current.policy, current.at, nil
}

func (a webRequest) recordLocalChange(r *http.Request, result, target string, before, after uint64) error {
	at, err := a.checkChange(r, "console")
	if err != nil {
		return err
	}
	e := a.decision
	e.at, e.result, e.target, e.before, e.after = at, result, webDigest(target), before, after
	if err := a.gate.audit(e); err != nil {
		return errWebChangeAudit
	}
	return nil
}

func webChangeError(w http.ResponseWriter, err error) {
	status := http.StatusServiceUnavailable
	if errors.Is(err, errWebChangeAccess) {
		status = http.StatusForbidden
	}
	http.Error(w, http.StatusText(status), status)
}

func (g webGate) current(r *http.Request, started time.Time) (webRequest, bool) {
	a, ok := r.Context().Value(verifiedAccessKey{}).(verifiedAccess)
	if !ok || g.lookup == nil || g.host == "" || g.client == "" || r.TLS == nil || r.Host != g.host || r.Context().Err() != nil ||
		a.client != g.client || a.issuer == "" || a.subject == "" || a.from.IsZero() || started.Before(a.from) || !started.Before(a.until) {
		return webRequest{}, false
	}
	cookies := r.CookiesNamed(webSessionCookie)
	if len(cookies) != 1 || cookies[0].Value == "" || len(cookies[0].Value) > 128 || sha256.Sum256([]byte(cookies[0].Value)) != a.session {
		return webRequest{}, false
	}
	session, policy := g.lookup(a.session)
	// The authority can block. Check that ingress and session cover the
	// lookup, then use its completion time for policy and approval checks.
	now := g.now()
	if session == nil || policy == nil || r.Context().Err() != nil || now.Before(started) || !now.Before(a.until) {
		return webRequest{}, false
	}
	p := session.principal
	if p.Provider != webauth.Provider || a.issuer != p.Issuer || a.subject != p.Subject || p.Revoked ||
		p.AuthenticatedAt.IsZero() || started.Before(p.AuthenticatedAt) || !now.Before(p.ExpiresAt) {
		return webRequest{}, false
	}
	return webRequest{session: session, policy: policy, at: now}, true
}

// Match the very mux used for dispatch. GET / is a subtree fallback; no
// unrecognized child, redirect or method inherits the dashboard's grant.
// Aggregates need a console-wide grant. A single-asset grant never suffices.
func webRoute(mux *http.ServeMux, r *http.Request) (string, webauth.Operation) {
	if r.URL.Path != path.Clean(r.URL.Path) || r.URL.EscapedPath() != r.URL.Path || strings.Contains(r.URL.Path, "\\") {
		return "unmapped", ""
	}
	if manualAPINamespace(r.URL.Path) {
		return manualAPIRoot, ""
	}
	_, pattern := mux.Handler(r)
	switch pattern {
	case "GET " + findingCasesPath:
		return pattern, webauth.Read
	case "POST " + findingCasesPath, "GET " + findingCasePath, "POST " + findingCasePath:
		return pattern, webauth.Investigate
	case "GET /":
		if r.URL.Path == "/" {
			return pattern, webauth.Read
		}
	case "GET /security", "GET /security/trends", "GET /assets", "GET /assets/{id}", "GET /alerts/{id}", "GET /reports/vulnerabilities",
		"GET /findings", "GET /findings/{id}", "GET /findings/{id}/priority-preview", "GET /findings/actions",
		"GET /findings/saved", "GET /findings/saved/results", "GET /findings/saved.js",
		"GET /findings/saved/private", "GET /findings/saved/private/results",
		"GET /api/v1/assets", "GET /api/v1/findings", "GET /api/v1/findings/{id}",
		"GET /api/v1/findings/{id}/related", "GET /api/v1/findings/{id}/priority-preview", "GET /api/v1/openapi.json":
		return pattern, webauth.Read
	case "GET " + assetDeploymentSettingsPattern, "POST " + assetDeploymentSettingsPattern:
		return pattern, webauth.ManageConnections
	case "GET /integrations", "GET /integrations/coverage", "GET /api/v1/connectors/status", "GET /api/v2/connectors/status":
		return pattern, webauth.ManageConnections
	case "POST /settings/appearance", "POST /settings/repositories/exclude", "POST /settings/repositories/include":
		return pattern, webauth.ManageOperations
	case "POST /settings/finding-searches",
		"GET /settings/finding-context/{id}", "GET /settings/finding-context/{id}/from-asset",
		"POST /settings/finding-context/{id}", "POST /settings/finding-context/{id}/from-asset":
		return pattern, webauth.Investigate
	case "GET /api/v1/findings/{id}/triage", "POST /api/v1/findings/{id}/triage":
		return pattern, webauth.Triage
	}
	// Keep the registered pattern in denials for TUI, SSE, approval, etc.
	// Never record a redirect path, the dashboard fallback or a raw URL.
	if pattern != "GET /" && strings.Contains(pattern, " /") {
		return pattern, ""
	}
	return "unmapped", ""
}

func (s *Server) webScope(r *http.Request, route string, op webauth.Operation) string {
	if route == "GET "+assetDeploymentSettingsPattern || route == "POST "+assetDeploymentSettingsPattern {
		// Route matching precedes dispatch, so PathValue is not populated here.
		id := strings.TrimPrefix(r.URL.Path, assetDeploymentSettingsPrefix)
		asset, err := s.deploymentSettingsAsset(r.Context(), id)
		if err != nil {
			return ""
		}
		return "asset:" + asset.ID
	}

	var prefix string
	switch {
	case route == "GET /api/v1/findings/{id}" || op == webauth.Triage || isInvestigationRoute(route):
		prefix = "/api/v1/findings/"
	case op == webauth.Investigate:
		if route == "POST /settings/finding-searches" {
			return "console"
		}
		prefix = "/settings/finding-context/"
	default:
		return "console"
	}
	id, _, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, prefix), "/")
	if !validFindingAPIID(id) {
		return ""
	}
	detail, err := s.store.GetFindingDetail(r.Context(), id)
	if err != nil || detail.Finding.ID != id || !validFindingAPIID(detail.Asset.ID) || detail.Finding.AssetID != detail.Asset.ID {
		return ""
	}
	return "asset:" + detail.Asset.ID
}

func (g webGate) formToken(w http.ResponseWriter, r *http.Request) string {
	origins := r.Header.Values("Origin")
	sites := r.Header.Values("Sec-Fetch-Site")
	if len(origins) != 1 || origins[0] != "https://"+g.host ||
		len(sites) > 1 || (len(sites) == 1 && sites[0] != "same-origin") ||
		len(r.Header.Values("Content-Type")) != 1 || r.Header.Get("Content-Type") != "application/x-www-form-urlencoded" {
		return ""
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	if r.ParseForm() != nil || len(r.PostForm["csrf_token"]) != 1 || r.URL.Query().Has("csrf_token") {
		return ""
	}
	return r.PostForm.Get("csrf_token")
}

// The legacy local endpoint accepts clients without revisions and reads
// FormValue (including URL parameters). Require a single versioned body here.
func versionedRepositoryForm(r *http.Request) bool {
	if r.URL.RawQuery != "" {
		return false
	}
	for _, field := range []string{"owner", "repo", "revision"} {
		if len(r.PostForm[field]) != 1 || strings.TrimSpace(r.PostForm.Get(field)) == "" {
			return false
		}
	}
	return true
}

// protectedHandler is a separate offline composition. Start and Handler never
// install a synthetic identity source. Authorize before any outer dispatcher.
func (s *Server) protectedHandler(mux *http.ServeMux, g webGate) http.Handler {
	if g.searches != nil {
		mux.HandleFunc("GET /findings/saved/private", s.handlePrivateSearches)
		mux.HandleFunc("GET /findings/saved/private/results", s.handlePrivateResults)
		mux.HandleFunc("POST /settings/finding-searches", s.handlePrivateChange)
	}
	mux.HandleFunc("GET /api/v1/findings/{id}/triage", s.handleTriageHistory)
	mux.HandleFunc("POST /api/v1/findings/{id}/triage", s.handleTriageChange)
	next := s.serveRoutes(mux)
	s.registerInvestigationAccess(mux)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if g.now == nil || g.audit == nil {
			http.Error(w, "Service Unavailable", http.StatusServiceUnavailable)
			return
		}
		route, op := webRoute(mux, r)
		event := webDecision{id: webDigest(rand.Text()), at: g.now(), route: route, operation: op}
		if isInvestigationRoute(route) {
			event.target = webDigest(r.URL.Path)
		}
		record := func(result string, status int) bool {
			event.result = result
			if err := g.audit(event); err != nil {
				status = http.StatusServiceUnavailable
			}
			if status != 0 {
				http.Error(w, http.StatusText(status), status)
				return false
			}
			return true
		}
		auth, ok := g.current(r, event.at)
		if !ok {
			record("unauthenticated", http.StatusUnauthorized)
			return
		}
		p := auth.session.principal
		event.at = auth.at
		event.actor = webDigest(p.Issuer + "\x00" + p.Subject)
		event.scope = s.webScope(r, route, op)
		if !auth.policy.Allows(p, event.scope, op, event.at) {
			record("forbidden", http.StatusForbidden)
			return
		}
		if r.Method == http.MethodPost {
			token := g.formToken(w, r)
			if !auth.session.consume(token) {
				record("csrf_denied", http.StatusForbidden)
				return
			}
			if (route == "POST /settings/repositories/exclude" || route == "POST /settings/repositories/include") && !versionedRepositoryForm(r) {
				record("invalid_form", http.StatusForbidden)
				return
			}
			auth.submitted = token
		}
		if !record("allow", 0) {
			return
		}
		// Body parsing, object resolution and audit can block. Never carry a
		// stale grant, expired ingress or replaced session across those waits.
		current, ok := g.current(r, g.now())
		if !ok || current.session != auth.session || !current.policy.Allows(p, event.scope, op, current.at) {
			event.at = g.now()
			record("access_changed", http.StatusForbidden)
			return
		}
		current.submitted = auth.submitted
		current.gate, current.decision = g, event
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), webRequestKey{}, current)))
	})
}
