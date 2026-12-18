package web

import (
	"errors"
	"net/http"
	"slices"
	"strconv"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/store"
	"github.com/g-kari/dependabot-alert-notice/internal/webauth"
)

const (
	findingCasesPath = "/api/v1/findings/{id}/cases"
	findingCasePath  = findingCasesPath + "/{caseID}"
)

func isInvestigationRoute(route string) bool {
	return route == "GET "+findingCasesPath || route == "POST "+findingCasesPath ||
		route == "GET "+findingCasePath || route == "POST "+findingCasePath
}

// Only the synthetic gate registers these routes. The outer gate checks the
// entry Finding. Private notes additionally require all original Asset grants.
func (s *Server) registerInvestigationAccess(mux *http.ServeMux) {
	mux.HandleFunc("GET "+findingCasesPath, s.handleInvestigationSummaries)
	mux.HandleFunc("GET "+findingCasePath, s.handleInvestigationHistory)
	mux.HandleFunc("POST "+findingCasesPath, s.handleInvestigationChange)
	mux.HandleFunc("POST "+findingCasePath, s.handleInvestigationChange)
}

func (s *Server) handleInvestigationSummaries(w http.ResponseWriter, r *http.Request) {
	auth, ok := r.Context().Value(webRequestKey{}).(webRequest)
	if !ok || auth.decision.operation != webauth.Read {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}
	if r.URL.RawQuery != "" {
		http.Error(w, "Bad Request", http.StatusBadRequest)
		return
	}
	items, err := s.store.FindingInvestigations(r.Context(), r.PathValue("id"), auth.at)
	if err != nil {
		webChangeError(w, err)
		return
	}
	if _, err := auth.checkInvestigation(r, nil); err != nil {
		auth.investigationError(w, err)
		return
	}
	writeFindingsAPIJSON(w, http.StatusOK, struct {
		Items []store.InvestigationSummary `json:"items"`
		Token string                       `json:"csrf_token"`
	}{items, auth.session.token()})
}

func (a webRequest) investigationAccess(r *http.Request) store.InvestigationAccess {
	return store.InvestigationAccess{
		Anchor: r.PathValue("id"), DecisionID: a.decision.id, ActorDigest: a.decision.actor,
		Recheck: func(members []store.InvestigationMember) (time.Time, error) {
			return a.checkInvestigation(r, members)
		},
	}
}

// A lookup can block. Check ingress and every grant together at completion,
// even when the entry route only returns a redacted summary.
func (a webRequest) checkInvestigation(r *http.Request, members []store.InvestigationMember) (time.Time, error) {
	current, ok := a.gate.current(r, a.gate.now())
	now := a.gate.now()
	proof, verified := r.Context().Value(verifiedAccessKey{}).(verifiedAccess)
	if !ok || !verified || current.session != a.session || r.Context().Err() != nil ||
		now.Before(a.at) || now.Before(current.at) || !now.Before(proof.until) ||
		!current.policy.Allows(a.session.principal, a.decision.scope, a.decision.operation, now) {
		return time.Time{}, errWebChangeAccess
	}
	for _, m := range members {
		scope := "asset:" + m.AssetID
		if !validFindingAPIID(m.AssetID) || (m.FindingID == r.PathValue("id") && scope != a.decision.scope) ||
			!current.policy.Allows(a.session.principal, scope, webauth.Investigate, now) {
			return time.Time{}, errWebChangeAccess
		}
	}
	return now, nil
}

func (s *Server) handleInvestigationHistory(w http.ResponseWriter, r *http.Request) {
	auth, ok := r.Context().Value(webRequestKey{}).(webRequest)
	if !ok || auth.decision.operation != webauth.Investigate {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}
	query, err := parseFindingsAPIValues(r.URL.RawQuery, "before")
	var before int
	if err == nil && query.Has("before") {
		before, err = strconv.Atoi(query.Get("before"))
	}
	if err != nil || before < 0 {
		http.Error(w, "Bad Request", http.StatusBadRequest)
		return
	}
	page, err := s.store.AuthorizedInvestigationHistory(r.Context(), r.PathValue("caseID"), before, auth.investigationAccess(r))
	if err != nil {
		auth.investigationError(w, err)
		return
	}
	writeFindingsAPIJSON(w, http.StatusOK, struct {
		store.InvestigationTimeline
		Token string `json:"csrf_token"`
	}{page, auth.session.token()})
}

func (s *Server) handleInvestigationChange(w http.ResponseWriter, r *http.Request) {
	auth, ok := r.Context().Value(webRequestKey{}).(webRequest)
	if !ok || auth.decision.operation != webauth.Investigate || auth.submitted == "" {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}
	change, err := investigationCommand(r)
	if err != nil {
		auth.investigationError(w, err)
		return
	}
	c, err := s.store.WriteAuditedInvestigation(r.Context(), change, auth.investigationAccess(r))
	if err != nil {
		auth.investigationError(w, err)
		return
	}
	writeFindingsAPIJSON(w, http.StatusOK, struct {
		ID       string `json:"id"`
		Revision int    `json:"revision"`
		Status   string `json:"status"`
	}{c.ID, c.Revision, c.Status})
}

func investigationCommand(r *http.Request) (store.InvestigationChange, error) {
	v := r.PostForm
	c := store.InvestigationChange{ID: r.PathValue("caseID"), Action: v.Get("action"), Reason: v.Get("reason")}
	if r.URL.RawQuery != "" || (c.Action == "create") != (c.ID == "") {
		return c, store.ErrInvalidInvestigation
	}
	fields := []string{"action", "reason", "csrf_token"}
	if c.ID != "" {
		fields = append(fields, "revision")
		revision, err := strconv.Atoi(v.Get("revision"))
		if err != nil || revision < 1 || strconv.Itoa(revision) != v.Get("revision") {
			return c, store.ErrInvalidInvestigation
		}
		c.Revision = revision
	}
	switch c.Action {
	case "create", "update":
		if c.Action == "create" {
			fields = append(fields, "finding_id", "name")
			c.Findings, c.Name = v["finding_id"], v.Get("name")
			if len(c.Findings) == 0 || len(c.Findings) > 30 {
				return c, store.ErrInvalidInvestigation
			}
			for _, id := range c.Findings {
				if !validFindingAPIID(id) {
					return c, store.ErrInvalidInvestigation
				}
			}
		} else {
			fields = append(fields, "status")
			c.Status = v.Get("status")
		}
		fields = append(fields, "owner", "next", "due")
		c.Owner, c.Next = v.Get("owner"), v.Get("next")
		if v.Has("due") {
			due, err := time.Parse(time.RFC3339, v.Get("due"))
			if err != nil || due.IsZero() {
				return c, store.ErrInvalidInvestigation
			}
			c.Due = due
		}
	case "comment":
	case "decision":
		fields = append(fields, "evidence_ref")
		c.Evidence = v.Get("evidence_ref")
	case "detach", "reopen":
		fields = append(fields, "target")
		c.Target = v.Get("target")
		if !validFindingAPIID(c.Target) {
			return c, store.ErrInvalidInvestigation
		}
		if c.Action == "reopen" {
			fields = append(fields, "evidence_ref")
			c.Evidence = v.Get("evidence_ref")
			if !validFindingAPIID(c.Evidence) {
				return c, store.ErrInvalidInvestigation
			}
		}
	default:
		return c, store.ErrInvalidInvestigation
	}
	for field, values := range v {
		if !slices.Contains(fields, field) || (field != "finding_id" && len(values) != 1) {
			return c, store.ErrInvalidInvestigation
		}
	}
	return c, nil
}

func (a webRequest) investigationError(w http.ResponseWriter, err error) {
	status := http.StatusServiceUnavailable
	switch {
	case errors.Is(err, store.ErrInvestigationScope), errors.Is(err, errWebChangeAccess):
		status = http.StatusForbidden
	case errors.Is(err, store.ErrInvestigationConflict):
		status = http.StatusConflict
	case errors.Is(err, store.ErrInvalidInvestigation):
		status = http.StatusBadRequest
	}
	event := a.decision
	event.at, event.result = a.gate.now(), "investigation_denied"
	if err := a.gate.audit(event); err != nil {
		status = http.StatusServiceUnavailable
	}
	http.Error(w, http.StatusText(status), status)
}
