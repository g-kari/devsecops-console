package web

import (
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/findingtriage"
	"github.com/g-kari/dependabot-alert-notice/internal/model"
	"github.com/g-kari/dependabot-alert-notice/internal/store"
	"github.com/g-kari/dependabot-alert-notice/internal/webauth"
)

// Private endpoints of the offline protected router only. Even the history
// requires the exact Asset triage grant because it includes free-text reasons.
func (s *Server) handleTriageHistory(w http.ResponseWriter, r *http.Request) {
	auth, ok := r.Context().Value(webRequestKey{}).(webRequest)
	if !ok || auth.decision.operation != webauth.Triage {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}
	query, err := parseFindingsAPIValues(r.URL.RawQuery, "before")
	var before uint64
	if err == nil && query.Has("before") {
		before, err = strconv.ParseUint(query.Get("before"), 10, 63)
	}
	if err != nil {
		http.Error(w, "Bad Request", http.StatusBadRequest)
		return
	}
	page, err := s.store.FindingTriageHistory(r.Context(), r.PathValue("id"), auth.decision.scope, before)
	if err != nil {
		triageError(w, err)
		return
	}
	if _, err := auth.checkChange(r, auth.decision.scope); err != nil {
		webChangeError(w, err)
		return
	}
	writeFindingsAPIJSON(w, http.StatusOK, struct {
		store.FindingTriagePage
		Token string `json:"csrf_token"`
	}{page, auth.session.token()})
}

func (s *Server) handleTriageChange(w http.ResponseWriter, r *http.Request) {
	auth, ok := r.Context().Value(webRequestKey{}).(webRequest)
	if !ok || auth.decision.operation != webauth.Triage || auth.submitted == "" {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}
	cmd, err := triageCommand(r)
	if err != nil {
		triageError(w, err)
		return
	}
	receipt, err := s.store.WriteFindingTriage(r.Context(), cmd, store.FindingTriageAccess{
		DecisionID: auth.decision.id, Principal: auth.session.principal, Exception: auth.gate.exception,
		Recheck: func(scope string) (*webauth.Policy, time.Time, error) { return auth.recheck(r, scope) },
	})
	if err != nil {
		triageError(w, err)
		return
	}
	// Always describe the committed revision, never the potentially newer head.
	writeFindingsAPIJSON(w, http.StatusOK, struct {
		CommandID string             `json:"command_id"`
		Revision  uint64             `json:"revision"`
		Status    model.TriageStatus `json:"status"`
		At        time.Time          `json:"applied_at"`
	}{receipt.CommandID, receipt.NewRevision, receipt.Status, receipt.AppliedAt})
}

func triageCommand(r *http.Request) (findingtriage.Command, error) {
	var none findingtriage.Command
	if r.URL.RawQuery != "" {
		return none, findingtriage.ErrInvalidCommand
	}
	for name, values := range r.PostForm {
		if len(values) != 1 {
			return none, findingtriage.ErrInvalidCommand
		}
		switch name {
		case "csrf_token", "command_id", "revision", "status", "owner", "reason", "evidence_ref", "exception_id":
		default:
			return none, findingtriage.ErrInvalidCommand
		}
	}
	v := r.PostForm
	revision, err := strconv.ParseUint(v.Get("revision"), 10, 63)
	if err != nil || strconv.FormatUint(revision, 10) != v.Get("revision") {
		return none, findingtriage.ErrInvalidCommand
	}
	return findingtriage.Command{
		ID: v.Get("command_id"), FindingID: r.PathValue("id"), ExpectedRevision: revision, To: model.TriageStatus(v.Get("status")),
		Owner: v.Get("owner"), Reason: v.Get("reason"), EvidenceRef: v.Get("evidence_ref"), ExceptionID: v.Get("exception_id"),
	}, nil
}

func triageError(w http.ResponseWriter, err error) {
	status := http.StatusServiceUnavailable
	switch {
	case errors.Is(err, findingtriage.ErrInvalidCommand):
		status = http.StatusBadRequest
	case errors.Is(err, errWebChangeAccess), errors.Is(err, findingtriage.ErrUnauthorized), errors.Is(err, findingtriage.ErrException):
		status = http.StatusForbidden
	case errors.Is(err, findingtriage.ErrTransition), errors.Is(err, findingtriage.ErrStaleRevision), errors.Is(err, findingtriage.ErrIdempotencyConflict):
		status = http.StatusConflict
	}
	http.Error(w, http.StatusText(status), status)
}
