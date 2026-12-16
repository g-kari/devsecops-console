package web

import "net/http"

// Only redirect to a verified, locally associated issue. No target URL or
// credentials are accepted from the browser, and no Linear API call is made.
func (s *Server) openLinearIssue(w http.ResponseWriter, r *http.Request) {
	if !s.nativeFindingsGET(w, r) {
		return
	}
	id, team := r.PathValue("id"), r.PathValue("team")
	if !validFindingAPIID(id) || !validFindingAPIID(team) || r.URL.RawQuery != "" {
		s.nativeFindingsError(w, r, http.StatusBadRequest)
		return
	}
	links, err := s.store.LinearLinks(r.Context(), id)
	if err != nil {
		s.nativeFindingReadError(w, r, "linear_links", err)
		return
	}
	for _, link := range links {
		i := link.Issue
		if i.Matches(team, i.ID) {
			w.Header().Set("Referrer-Policy", "no-referrer")
			http.Redirect(w, r, i.Link(), http.StatusFound)
			return
		}
	}
	s.nativeFindingsError(w, r, http.StatusNotFound)
}
