package web

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/model"
	"github.com/g-kari/dependabot-alert-notice/internal/store"
	"github.com/g-kari/dependabot-alert-notice/internal/webauth"
)

const (
	assetDeploymentSettingsPrefix  = "/settings/deployment-bindings/"
	assetDeploymentSettingsPattern = assetDeploymentSettingsPrefix + "{id}"
)

func (s *Server) registerAssetDeploymentSettings(mux *http.ServeMux) {
	// Handler/Start do not install a verified principal today. Registering
	// the route must not make the ordinary local handler a write authority.
	mux.HandleFunc("GET "+assetDeploymentSettingsPattern, s.handleAssetDeploymentSettings)
	mux.Handle("POST "+assetDeploymentSettingsPattern, http.NewCrossOriginProtection().Handler(http.HandlerFunc(s.handleAssetDeploymentSettings)))
}

func assetDeploymentSettingsURL(r *http.Request, id string) string {
	auth, ok := r.Context().Value(webRequestKey{}).(webRequest)
	if !ok || auth.session == nil || !validFindingAPIID(id) || !auth.policy.Allows(auth.session.principal, "asset:"+id, webauth.ManageConnections, auth.at) {
		return ""
	}
	return assetDeploymentSettingsPrefix + url.PathEscape(id)
}

// Resolve the scope from the stored resource, not a scope/account in form
// data. The smallest supported detail query keeps authorization bounded.
func (s *Server) deploymentSettingsAsset(ctx context.Context, id string) (model.Asset, error) {
	if !validFindingAPIID(id) {
		return model.Asset{}, store.ErrAssetNotFound
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	detail, err := s.store.GetConsoleAssetDetail(ctx, id, store.FindingQuery{Limit: 1})
	if err != nil {
		return model.Asset{}, err
	}
	if detail.Asset.ID != id {
		return model.Asset{}, store.ErrAssetNotFound
	}
	return detail.Asset, nil
}

type assetDeploymentSettingsPage struct {
	Title, ActionURL, BackURL, AssetID, CSRF string
	Bindings                                 []store.CloudflareDeploymentBinding
	Incomplete                               bool
}

func (s *Server) handleAssetDeploymentSettings(w http.ResponseWriter, r *http.Request) {
	nativeFindingsHeaders(w)
	w.Header().Set("Referrer-Policy", "no-referrer")
	reject := func(status int) { http.Error(w, http.StatusText(status), status) }
	auth, ok := r.Context().Value(webRequestKey{}).(webRequest)
	id := r.PathValue("id")
	if !ok || auth.session == nil || auth.decision.operation != webauth.ManageConnections || auth.decision.scope != "asset:"+id || !validFindingAPIID(id) {
		reject(http.StatusForbidden)
		return
	}
	if r.URL.RawQuery != "" {
		reject(http.StatusBadRequest)
		return
	}
	if _, err := s.deploymentSettingsAsset(r.Context(), id); err != nil {
		if errors.Is(err, store.ErrAssetNotFound) {
			reject(http.StatusNotFound)
		} else {
			reject(http.StatusServiceUnavailable)
		}
		return
	}
	if r.Method == http.MethodPost {
		if !validCSRF(w, r) {
			return
		}
		err := s.pauseAssetDeploymentBinding(r, auth, id)
		switch {
		case err == nil:
			http.Redirect(w, r, assetDeploymentSettingsPrefix+url.PathEscape(id), http.StatusSeeOther)
		case errors.Is(err, store.ErrInvalidDeploymentBinding):
			reject(http.StatusBadRequest)
		case errors.Is(err, store.ErrDeploymentBindingConflict):
			reject(http.StatusConflict)
		case errors.Is(err, errWebChangeAudit):
			reject(http.StatusServiceUnavailable)
		case errors.Is(err, store.ErrDeploymentBindingUnauthorized), errors.Is(err, errWebChangeAccess):
			reject(http.StatusForbidden)
		default:
			reject(http.StatusServiceUnavailable)
		}
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	page, err := s.store.ListCloudflareDeploymentBindings(ctx, id, assetDeploymentViewLimit)
	if err != nil {
		reject(http.StatusServiceUnavailable)
		return
	}
	if _, err := auth.checkChange(r, "asset:"+id); err != nil {
		webChangeError(w, err)
		return
	}
	data := assetDeploymentSettingsPage{Title: "保存済み配備先の設定", ActionURL: assetDeploymentSettingsPrefix + url.PathEscape(id), AssetID: id,
		Bindings: page.Bindings, Incomplete: !page.Complete, CSRF: issueCSRF(w, r)}
	if auth.policy.Allows(auth.session.principal, "console", webauth.Read, auth.at) {
		data.BackURL = "/assets/" + url.PathEscape(id)
	}
	s.renderNativeFindings(w, r, http.StatusOK, "asset_deployment_settings.html", data)
}

func (s *Server) pauseAssetDeploymentBinding(r *http.Request, auth webRequest, id string) error {
	if len(r.PostForm) != 4 {
		return store.ErrInvalidDeploymentBinding
	}
	for _, field := range []string{"csrf_token", "operation", "environment", "revision"} {
		if len(r.PostForm[field]) != 1 || r.PostForm.Get(field) == "" {
			return store.ErrInvalidDeploymentBinding
		}
	}
	if r.PostForm.Get("operation") != "pause" {
		return store.ErrInvalidDeploymentBinding
	}
	rev, err := strconv.ParseInt(r.PostForm.Get("revision"), 10, 64)
	if err != nil || rev <= 0 || strconv.FormatInt(rev, 10) != r.PostForm.Get("revision") {
		return store.ErrInvalidDeploymentBinding
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	b, err := s.store.GetCloudflareDeploymentBinding(ctx, id, r.PostForm.Get("environment"))
	if err != nil {
		return err
	}
	if b == nil || b.Revision != rev || !b.Enabled || b.Identity.AssetID != id {
		return store.ErrDeploymentBindingConflict
	}
	// The stored binding is the only source of the target, account, repository
	// and worker tag. A pause reduces scope and can never activate collection.
	b.Enabled = false
	candidate := *b
	_, err = s.store.PauseAuditedCloudflareDeploymentBinding(ctx, candidate, store.DeploymentBindingPauseAudit{
		DecisionID: auth.decision.id, ActorDigest: auth.decision.actor,
		Recheck: func(ctx context.Context, got model.DeploymentIdentity) (time.Time, error) {
			if err := ctx.Err(); err != nil {
				return time.Time{}, err
			}
			if got != candidate.Identity || got.AssetID != id {
				return time.Time{}, store.ErrDeploymentBindingUnauthorized
			}
			return auth.checkChange(r, "asset:"+id)
		},
	})
	return err
}
