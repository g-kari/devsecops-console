package web

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/g-kari/dependabot-alert-notice/internal/model"
	"github.com/g-kari/dependabot-alert-notice/internal/store"
	"github.com/g-kari/dependabot-alert-notice/internal/webauth"
)

func TestAssetDeploymentSettingsPauseIsScopedAndAudited(t *testing.T) {
	srv, db := newFindingsAPITestServer(t)
	seed := func(repo string, number int) store.CloudflareDeploymentBinding {
		t.Helper()
		fid := seedConsoleDependabot(t, db, repo, number, fmt.Sprintf("CVE-2099-%04d", number))
		finding, err := db.GetFindingDetail(t.Context(), fid)
		if err != nil {
			t.Fatal(err)
		}
		id := model.DeploymentIdentity{AssetID: finding.Asset.ID, Repository: finding.Asset.NativeID, Environment: "production", Provider: "cloudflare", Account: strings.Repeat("a", 32), Target: repo + "-worker"}
		b, err := db.SaveCloudflareDeploymentBinding(t.Context(), store.CloudflareDeploymentBinding{Identity: id, WorkerTag: strings.Repeat("b", 32), Enabled: true}, func(_ context.Context, got model.DeploymentIdentity) error {
			if got != id {
				return fmt.Errorf("wrong fixture binding")
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	binding := seed("gui-owner", 71)
	foreign := seed("gui-foreign", 72)
	route := "/settings/deployment-bindings/" + binding.Identity.AssetID
	scope := "asset:" + binding.Identity.AssetID
	access := newAccessFixture(t, scope, webauth.Admin)
	h := srv.protectedHandler(srv.routes(), access.gate)

	local := nativeConsoleRequest(t, srv, http.MethodGet, "/assets/"+binding.Identity.AssetID, http.StatusOK)
	if !strings.Contains(local, "認証済みの資産管理画面が必要") || strings.Contains(local, route) {
		t.Fatal("local asset page must explain unavailable settings, not expose a mutation link")
	}
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		req := httptest.NewRequest(method, "http://localhost"+route, nil)
		w := httptest.NewRecorder()
		srv.Handler().ServeHTTP(w, req)
		if w.Code != http.StatusForbidden {
			t.Fatalf("native %s = %d, want 403", method, w.Code)
		}
	}

	form := func() url.Values {
		return url.Values{"csrf_token": {access.session.token()}, "environment": {binding.Identity.Environment}, "revision": {strconv.FormatInt(binding.Revision, 10)}, "operation": {"pause"}}
	}
	for _, denied := range []string{"console", "asset:" + foreign.Identity.AssetID} {
		access.grant(t, denied, webauth.Admin)
		serveAccess(t, h, access.request(http.MethodGet, route, nil), 403)
		serveAccess(t, h, access.request(http.MethodPost, route, form()), 403)
	}
	for _, role := range []webauth.Role{webauth.Viewer, webauth.Analyst} {
		access.grant(t, scope, role)
		serveAccess(t, h, access.request(http.MethodGet, route, nil), 403)
		serveAccess(t, h, access.request(http.MethodPost, route, form()), 403)
	}
	access.grant(t, scope, webauth.Admin)
	body := serveAccess(t, h, access.request(http.MethodGet, route, nil), 200).Body.String()
	for _, want := range []string{binding.Identity.Repository, binding.Identity.Target, "取得を無効にする", "新規登録・再有効化", "name=\"revision\""} {
		if !strings.Contains(body, want) {
			t.Errorf("settings page missing %q", want)
		}
	}
	if strings.Contains(body, foreign.Identity.Target) {
		t.Fatal("foreign asset disclosed")
	}
	invalid := []struct {
		name   string
		change func(url.Values)
	}{
		{"new scope", func(v url.Values) { v.Set("environment", "foreign") }},
		{"arbitrary account", func(v url.Values) { v.Set("account", "another-account") }},
		{"retarget", func(v url.Values) { v.Set("target", "new-worker") }},
		{"reactivate", func(v url.Values) { v.Set("operation", "enable") }},
		{"duplicate field", func(v url.Values) { v.Add("revision", "12") }},
		{"zero revision", func(v url.Values) { v.Set("revision", "0") }},
	}
	for _, tc := range invalid {
		t.Run(tc.name, func(t *testing.T) {
			v := form()
			tc.change(v)
			w := httptest.NewRecorder()
			h.ServeHTTP(w, access.request(http.MethodPost, route, v))
			if w.Code != http.StatusBadRequest && w.Code != http.StatusConflict {
				t.Fatalf("invalid form got %d", w.Code)
			}
		})
	}
	r := access.request(http.MethodPost, route, form())
	r.Header.Set("Origin", "https://foreign.invalid")
	serveAccess(t, h, r, http.StatusForbidden)
	v := form()
	v.Set("csrf_token", "wrong")
	serveAccess(t, h, access.request(http.MethodPost, route, v), 403)
	v = form()
	v.Set("revision", strconv.FormatInt(binding.Revision+999, 10))
	serveAccess(t, h, access.request(http.MethodPost, route, v), 409)
	before, err := db.GetCloudflareDeploymentBinding(t.Context(), binding.Identity.AssetID, binding.Identity.Environment)
	if err != nil || !reflect.DeepEqual(*before, binding) {
		t.Fatalf("denial changed binding: %+v %v", before, err)
	}
	// At the transaction's initial access recheck, loss of authorization
	// plus an unavailable audit sink produces a generic 503, not a raw error.
	badGate := access.gate
	originalLookup, originalAudit := badGate.lookup, badGate.audit
	lookups := 0
	badGate.lookup = func(key [32]byte) (*webSession, *webauth.Policy) {
		lookups++
		if lookups >= 3 {
			return nil, nil
		}
		return originalLookup(key)
	}
	badGate.audit = func(event webDecision) error {
		if event.result == "access_changed" {
			return errors.New("synthetic audit unavailable")
		}
		return originalAudit(event)
	}
	serveAccess(t, srv.protectedHandler(srv.routes(), badGate), access.request(http.MethodPost, route, form()), 503)
	v = form()
	w := serveAccess(t, h, access.request(http.MethodPost, route, v), 303)
	if w.Header().Get("Location") != route {
		t.Fatalf("unexpected redirect %q", w.Header().Get("Location"))
	}
	got, err := db.GetCloudflareDeploymentBinding(t.Context(), binding.Identity.AssetID, binding.Identity.Environment)
	if err != nil || got == nil || got.Enabled || got.Identity != binding.Identity || got.WorkerTag != binding.WorkerTag || got.Revision <= binding.Revision {
		t.Fatalf("pause changed scope or failed: %+v %v", got, err)
	}
	other, err := db.GetCloudflareDeploymentBinding(t.Context(), foreign.Identity.AssetID, foreign.Identity.Environment)
	if err != nil || !reflect.DeepEqual(*other, foreign) {
		t.Fatalf("foreign changed: %+v %v", other, err)
	}
	events, err := db.QueryEvents(t.Context(), binding.Identity.AssetID)
	if err != nil || len(events) != 1 || events[0].EventType != "asset.deployment_binding_paused" || events[0].BeforeRef != fmt.Sprintf("deployment-binding:%x:%d", sha256.Sum256([]byte(binding.Identity.AssetID+"\x00"+binding.Identity.Environment)), binding.Revision) || events[0].AfterRef != fmt.Sprintf("deployment-binding:%x:%d", sha256.Sum256([]byte(got.Identity.AssetID+"\x00"+got.Identity.Environment)), got.Revision) {
		t.Fatalf("missing transactional audit: %+v %v", events, err)
	}
	// Reusing the form is rejected; reopening renders a tombstone, not a way to re-enable.
	serveAccess(t, h, access.request(http.MethodPost, route, v), 403)
	body = serveAccess(t, h, access.request(http.MethodGet, route, nil), 200).Body.String()
	if !strings.Contains(body, "無効") || strings.Contains(body, "value=\"pause\"") {
		t.Fatal("disabled binding still has write control")
	}
}

func TestAssetDeploymentSettingsLinkRequiresExactAssetAdmin(t *testing.T) {
	srv, db := newFindingsAPITestServer(t)
	fid := seedConsoleDependabot(t, db, "settings-link", 73, "CVE-2099-0073")
	d, err := db.GetFindingDetail(t.Context(), fid)
	if err != nil {
		t.Fatal(err)
	}
	id := d.Asset.ID
	route := "/settings/deployment-bindings/" + id
	access := newAccessFixture(t, "console", webauth.Admin)
	h := srv.protectedHandler(srv.routes(), access.gate)
	read := func() string {
		return serveAccess(t, h, access.request(http.MethodGet, "/assets/"+id, nil), 200).Body.String()
	}
	if body := read(); strings.Contains(body, route) || !strings.Contains(body, "認証済みの資産管理画面が必要") {
		t.Fatal("console admin without exact asset grant sees settings link")
	}
	access.policy, err = webauth.NewPolicy(access.proof.issuer, []webauth.Grant{
		{Subject: access.proof.subject, Scope: "console", Role: webauth.Viewer},
		{Subject: access.proof.subject, Scope: "asset:" + id, Role: webauth.Admin},
	})
	if err != nil {
		t.Fatal(err)
	}
	if body := read(); !strings.Contains(body, route) {
		t.Fatal("asset admin cannot reach settings from asset detail")
	}
	body := serveAccess(t, h, access.request(http.MethodGet, route, nil), 200).Body.String()
	if !strings.Contains(body, "この資産に保存済み配備先はありません") || strings.Contains(body, "value=\"pause\"") || !strings.Contains(body, "/assets/"+id) {
		t.Fatal("unconfigured state or return link missing")
	}
	access.grant(t, "asset:nonexistent", webauth.Admin)
	serveAccess(t, h, access.request(http.MethodGet, "/settings/deployment-bindings/nonexistent", nil), 403)
}
