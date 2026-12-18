package web

import (
	"crypto/rand"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/store"
	"github.com/g-kari/dependabot-alert-notice/internal/webauth"
)

// Closed vocabularies keep arbitrary free text and pasted payloads out of the
// catalog. The temporary search's user-supplied name never leaves the page.
var privateSearchNames = []string{"初動確認", "担当確認", "修正版の確認", "本番の確認", "期限の確認", "再検査", "調査中", "引き継ぎ"}
var privateSources = []string{"dependabot", "trivy", "github_code_scanning", "github_secret_scanning", "cloudflare_waf", "cyclonedx", "sbom_feed"}
var privateEnvironments = []string{"production", "prod", "staging", "stage", "development", "dev", "test"}
var privateSearchID = regexp.MustCompile("^[A-Z2-7]{26,64}$")

// The page compares this opaque response marker after authorization. It is
// never accepted as proof of identity, access or CSRF. Replacing the session
// changes it even when the new login has the same catalog owner.
func (a webRequest) setSearchContext(w http.ResponseWriter) {
	s := a.session
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.searchNonce == "" {
		s.searchNonce = rand.Text()
	}
	w.Header().Set("X-Finding-Context", webDigest(s.searchNonce+"\x00"+a.searchOwner()))
}

func privateAccess(r *http.Request, op webauth.Operation) (webRequest, bool) {
	auth, ok := r.Context().Value(webRequestKey{}).(webRequest)
	return auth, ok && auth.gate.searches != nil && auth.decision.scope == "console" && auth.decision.operation == op &&
		(op != webauth.Investigate || auth.submitted != "")
}

func (a webRequest) searchOwner() string {
	// The gate derives actor from verified issuer and subject, independently
	// of the session generation. Separate clients even under the same issuer.
	return webDigest(a.decision.actor + "\x00" + a.gate.client)
}

// The normal native parser validates the actual filters. Additional checks
// narrow the persistent vocabulary. No supplied filter may silently disappear.
func privateConditions(item store.PrivateSearch) (savedSearch, string, bool) {
	if item.Version != "v1" || !slices.Contains(privateSearchNames, item.Name) {
		return savedSearch{}, "", false
	}
	search, err := parseSavedFilters(item.Conditions, true)
	if err != nil {
		return savedSearch{}, "", false
	}
	raw, err := url.ParseQuery(item.Conditions)
	if err != nil || raw.Has("q") || raw.Has("offset") ||
		(search.AssetID != "" && !validFindingAPIID(search.AssetID)) ||
		(search.Source != "" && !slices.Contains(privateSources, search.Source)) ||
		(search.filters.Environment != "" && !slices.Contains(privateEnvironments, search.filters.Environment)) {
		return savedSearch{}, "", false
	}
	values := search.values()
	values.Del("offset")
	for _, key := range []string{"task", "environment", "assignment", "priority"} {
		if value := raw.Get(key); value != "" {
			values.Set(key, value)
		}
	}
	// Only page size remains for an empty search.
	if len(values) <= 1 {
		return savedSearch{}, "", false
	}
	return search, values.Encode(), true
}

func privateRevision(raw string) (int64, bool) {
	n, err := strconv.ParseInt(raw, 10, 53)
	return n, err == nil && n >= 0 && strconv.FormatInt(n, 10) == raw
}

func privateCommand(r *http.Request) (string, store.PrivateSearch, bool) {
	v := r.PostForm
	for key, values := range v {
		if len(values) != 1 {
			return "", store.PrivateSearch{}, false
		}
		switch key {
		case "action", "id", "revision", "name", "version", "conditions", "csrf_token":
		default:
			return "", store.PrivateSearch{}, false
		}
	}
	action := v.Get("action")
	item := store.PrivateSearch{ID: v.Get("id"), Name: v.Get("name"), Version: v.Get("version"), Conditions: v.Get("conditions")}
	revision, ok := privateRevision(v.Get("revision"))
	if r.URL.RawQuery != "" || !ok {
		return "", item, false
	}
	item.Revision = revision
	switch action {
	case "delete":
		return action, item, len(v) == 4 && revision > 0 && privateSearchID.MatchString(item.ID)
	case "create":
		if len(v) != 6 || revision != 0 || v.Has("id") {
			return "", item, false
		}
	case "update":
		if len(v) != 7 || revision == 0 || !privateSearchID.MatchString(item.ID) {
			return "", item, false
		}
	default:
		return "", item, false
	}
	_, item.Conditions, ok = privateConditions(item)
	return action, item, ok
}

func (s *Server) handlePrivateChange(w http.ResponseWriter, r *http.Request) {
	auth, ok := privateAccess(r, webauth.Investigate)
	if !ok {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}
	action, item, ok := privateCommand(r)
	if !ok {
		http.Error(w, "Bad Request", http.StatusBadRequest)
		return
	}
	receipt, err := auth.gate.searches.Change(r.Context(), auth.searchOwner(), auth.decision.id, action, item, func() (time.Time, error) {
		return auth.checkChange(r, "console")
	})
	if errors.Is(err, store.ErrSearchConflict) {
		http.Error(w, "Conflict", http.StatusConflict)
		return
	}
	if err != nil {
		webChangeError(w, err)
		return
	}
	writeFindingsAPIJSON(w, http.StatusOK, receipt)
}

func (s *Server) handlePrivateSearches(w http.ResponseWriter, r *http.Request) {
	auth, ok := privateAccess(r, webauth.Read)
	if !ok {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}
	if r.URL.RawQuery != "" {
		http.Error(w, "Bad Request", http.StatusBadRequest)
		return
	}
	items, err := auth.gate.searches.List(r.Context(), auth.searchOwner(), "")
	if err != nil {
		webChangeError(w, err)
		return
	}
	for i, item := range items {
		_, canonical, valid := privateConditions(item)
		if !valid || item.Conditions != canonical {
			// Keep a deletable handle. Never echo unvalidated names or filters.
			items[i] = store.PrivateSearch{ID: item.ID, Revision: item.Revision}
		}
	}
	policy, at, err := auth.recheck(r, "console")
	if err != nil {
		webChangeError(w, err)
		return
	}
	token := ""
	if policy.Allows(auth.session.principal, "console", webauth.Investigate, at) {
		token = auth.session.token()
	}
	auth.setSearchContext(w)
	writeFindingsAPIJSON(w, http.StatusOK, struct {
		Items []store.PrivateSearch `json:"items"`
		Token string                `json:"csrf_token,omitempty"`
	}{items, token})
}

func (s *Server) handlePrivateResults(w http.ResponseWriter, r *http.Request) {
	auth, ok := privateAccess(r, webauth.Read)
	if !ok {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}
	v, err := parseFindingsAPIValues(r.Header.Get(savedSearchHeader), "id", "revision", "offset")
	revision, valid := privateRevision(v.Get("revision"))
	_, offset, pageErr := findingsAPIPagination(v)
	if r.URL.RawQuery != "" || len(r.Header.Values(savedSearchHeader)) != 1 || err != nil || pageErr != nil ||
		!valid || revision == 0 || !privateSearchID.MatchString(v.Get("id")) {
		http.Error(w, "Bad Request", http.StatusBadRequest)
		return
	}
	items, err := auth.gate.searches.List(r.Context(), auth.searchOwner(), v.Get("id"))
	if err != nil {
		webChangeError(w, err)
		return
	}
	if len(items) != 1 {
		http.Error(w, "Not Found", http.StatusNotFound)
		return
	}
	item := items[0]
	search, canonical, ok := privateConditions(item)
	if !ok || item.Conditions != canonical || item.Revision != revision {
		http.Error(w, "Conflict", http.StatusConflict)
		return
	}
	search.Offset = offset
	s.renderSavedResults(w, r, search)
}
