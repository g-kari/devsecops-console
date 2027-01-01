package web

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/g-kari/dependabot-alert-notice/internal/summary"
)

func aiRequest(method, body string) *http.Request {
	r := httptest.NewRequest(method, "http://localhost:8999/settings/ai", strings.NewReader(body))
	r.RemoteAddr = "127.0.0.1:3000"
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.AddCookie(&http.Cookie{Name: "csrf_token", Value: "test-token"})
	return r
}

func aiTestProfiles() []summary.Profile {
	return []summary.Profile{
		{ID: "hermes", Name: "Hermes Proxy", Configured: true},
		{ID: "compatible", Name: "OpenAI 互換 1", BaseVariable: "DEVSECOPS_AI_BASE_URL"},
		{ID: "compatible-2", Name: "OpenAI 互換 2", BaseVariable: "DEVSECOPS_AI_2_BASE_URL", Configured: true},
	}
}

func TestAISettingsIsLocalAndRejectsAmbiguousInput(t *testing.T) {
	handler := new(Server).aiSettingsHandler(aiTestProfiles, func(context.Context, string) ([]string, error) {
		t.Fatal("unexpected request to a provider")
		return nil, nil
	})
	const valid = "csrf_token=test-token&profile=compatible-2"
	for _, tc := range []struct {
		name string
		body string
		want int
	}{
		{"missing token", "profile=compatible-2", 403},
		{"wrong token", "csrf_token=other&profile=compatible-2", 403},
		{"unconfigured", "csrf_token=test-token&profile=compatible", 400},
		{"foreign identifier", "csrf_token=test-token&profile=OTHER_KEY", 400},
		{"duplicate", valid + "&profile=hermes", 400},
		{"arbitrary endpoint", valid + "&url=https://another.example", 400},
		{"arbitrary key", valid + "&api_key=other", 400},
		{"cross origin", valid, 403},
		{"query", valid, 400},
	} {
		r := aiRequest("POST", tc.body)
		switch tc.name {
		case "cross origin":
			r.Header.Set("Sec-Fetch-Site", "cross-site")
			r.Header.Set("Origin", "https://another.example")
		case "query":
			r.URL.RawQuery = "profile=hermes"
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != tc.want {
			t.Errorf("%s: expected %d, got %d", tc.name, tc.want, w.Code)
		}
	}

	// Guard the direct route too. POST always uses a fake requester.
	app := http.NewServeMux()
	new(Server).registerAISettings(app)
	for _, method := range []string{"GET", "POST"} {
		for _, kind := range []string{"remote", "host", "forwarded"} {
			r := aiRequest(method, valid)
			switch kind {
			case "remote":
				r.RemoteAddr = "192.0.2.1:12345"
			case "host":
				r.Host = "other.example"
			case "forwarded":
				r.Header.Set("X-Forwarded-For", "192.0.2.1")
			}
			w := httptest.NewRecorder()
			if method == "GET" {
				app.ServeHTTP(w, r)
			} else {
				handler.ServeHTTP(w, r)
			}
			if w.Code != 403 {
				t.Errorf("%s %s: expected local-only response 403, got %d", method, kind, w.Code)
			}
		}
	}
}

func TestAISettingsChecksOnlyTheSelectedProfile(t *testing.T) {
	calls := 0
	handler := new(Server).aiSettingsHandler(aiTestProfiles, func(_ context.Context, id string) ([]string, error) {
		calls++
		if id == "hermes" {
			return nil, errors.New("fixture-private-provider-message")
		}
		if id != "compatible-2" {
			t.Fatalf("expected second profile, got %q", id)
		}
		return []string{"example-model"}, nil
	})
	get := httptest.NewRecorder()
	handler.ServeHTTP(get, aiRequest("GET", ""))
	body := get.Body.String()
	if get.Code != 200 || calls != 0 || get.Header().Get("Cache-Control") != "no-store" ||
		!strings.Contains(body, "DEVSECOPS_AI_2_BASE_URL") || !strings.Contains(body, `value="compatible-2"`) ||
		strings.Contains(body, `value="compatible"`) || strings.Contains(body, "/api/logs-stream") {
		t.Fatal("GET must render configured choices and local setup instructions without any requests")
	}
	post := httptest.NewRecorder()
	handler.ServeHTTP(post, aiRequest("POST", "csrf_token=test-token&profile=compatible-2"))
	if post.Code != 200 || calls != 1 || !strings.Contains(post.Body.String(), "example-model") ||
		!strings.Contains(post.Header().Get("Set-Cookie"), lastAIProfile+"=compatible-2") {
		t.Fatal("expected one check, a model list and only the successful profile ID remembered")
	}
	if strings.Count(post.Body.String(), "ai generate --provider compatible-2 --model example-model --public") != 2 ||
		!strings.Contains(post.Body.String(), "Windows PowerShell") {
		t.Fatal("missing model-specific commands for both platforms")
	}
	failed := httptest.NewRecorder()
	r := aiRequest("POST", "csrf_token=test-token&profile=hermes")
	r.AddCookie(&http.Cookie{Name: lastAIProfile, Value: "compatible-2"})
	handler.ServeHTTP(failed, r)
	body = failed.Body.String()
	if calls != 2 || !strings.Contains(body, "一覧を取得できませんでした") || strings.Contains(body, "fixture-private") ||
		!strings.Contains(body, "前回取得") || failed.Header().Get("Set-Cookie") != "" {
		t.Fatal("a failed check must retain the previous choice without exposing the provider error or falling back")
	}
}

type fakeAIVault struct{ saves, reads, tests, deletes int }

func (v *fakeAIVault) Save(base, model, key string) error {
	v.saves++
	if base != "https://fixture.example" || model != "demo" || key != "fixture-secret" {
		return errors.New("fixture-secret")
	}
	return nil
}
func (v *fakeAIVault) Delete() error { v.deletes++; return nil }
func (v *fakeAIVault) Inspect(_ context.Context, test bool) (summary.SavedInfo, []string, error) {
	v.reads++
	if test {
		v.tests++
	}
	return summary.SavedInfo{Base: "https://fixture.example", Model: "demo"}, []string{"demo"}, nil
}

func TestAISettingsLocalVaultActionsAreExplicit(t *testing.T) {
	v := new(fakeAIVault)
	h := new(Server).aiHandler(aiTestProfiles, nil, v)
	call := func(body string, status int, contains string) {
		t.Helper()
		w := httptest.NewRecorder()
		h.ServeHTTP(w, aiRequest("POST", body))
		html := w.Body.String()
		if w.Code != status || strings.Contains(html, "fixture-secret") || !strings.Contains(html, contains) {
			t.Fatalf("unexpected response %d for %s", w.Code, contains)
		}
	}
	const save = "action=save&base=https://fixture.example&model=demo&key=fixture-secret"
	const token = "csrf_token=test-token&"
	call(save, 403, "")
	call(token+save+"&key=duplicate", 400, "")
	call(token+"action=test&base=https://fixture.example", 400, "")
	call(token+save, 200, "保存しました")
	call(token+save+"2", 200, "保存できません")
	call(token+"action=show", 200, "https://fixture.example")
	if v.saves != 2 || v.tests != 0 || v.reads != 1 {
		t.Fatal("implicit connection")
	}
	call(token+"action=test", 200, "保存したモデルを一覧で確認")
	call(token+"action=delete", 200, "削除しました")
	if v.tests != 1 || v.deletes != 1 || v.reads != 2 {
		t.Fatal("unexpected operations")
	}
}

// Operational provider cards must keep externally managed configuration
// instructions on the corresponding object, not send users to a generic list.
func TestAISettingsProviderCatalogGroupsAndScopedSetup(t *testing.T) {
	v := new(fakeAIVault)
	calls := 0
	h := new(Server).aiHandler(aiTestProfiles, func(_ context.Context, id string) ([]string, error) {
		calls++
		return []string{"example-model"}, nil
	}, v)
	get := httptest.NewRecorder()
	h.ServeHTTP(get, aiRequest("GET", ""))
	html := get.Body.String()
	for _, marker := range []string{
		`id="local-provider-heading"`,
		`id="external-provider-heading"`,
		`id="ai-setup-compatible"`,
		`id="ai-setup-compatible-2"`,
		`aria-label="OpenAI 互換 1 の環境変数設定方法"`,
		`aria-label="OpenAI 互換 2 の環境変数設定方法"`,
	} {
		if !strings.Contains(html, marker) {
			t.Errorf("catalog missing %s", marker)
		}
	}
	start := strings.Index(html, `id="ai-profile-compatible"`)
	end := strings.Index(html, `id="ai-profile-compatible-2"`)
	if start < 0 || end <= start {
		t.Fatal("missing or reordered external profiles")
	}
	first := html[start:end]
	if !strings.Contains(first, "DEVSECOPS_AI_BASE_URL") ||
		strings.Contains(first, "DEVSECOPS_AI_2_BASE_URL") ||
		strings.Contains(first, `href="#setup-heading"`) ||
		strings.Contains(first, `value="compatible"`) {
		t.Fatal("unconfigured profile must offer scoped setup only")
	}
	if calls != 0 || v.saves != 0 || v.tests != 0 || v.reads != 0 || v.deletes != 0 {
		t.Fatal("catalog GET must not inspect secrets, send requests or change settings")
	}
	post := httptest.NewRecorder()
	h.ServeHTTP(post, aiRequest("POST", "csrf_token=test-token&profile=compatible-2"))
	if post.Code != 200 || calls != 1 ||
		!strings.Contains(providerCard(t, post.Body.String(), "compatible-2"), `aria-label="OpenAI 互換 2 の今回の取得結果を見る"`) ||
		strings.Contains(providerCard(t, post.Body.String(), "hermes"), "今回の取得結果を見る") ||
		strings.Contains(providerCard(t, post.Body.String(), "compatible"), "今回の取得結果を見る") ||
		!strings.Contains(post.Body.String(), "example-model") ||
		!strings.Contains(post.Body.String(), "生成可否は未確認") {
		t.Fatal("current result must be reachable from precisely the checked card without claiming generation")
	}
	saved := httptest.NewRecorder()
	h.ServeHTTP(saved, aiRequest("POST", "csrf_token=test-token&action=test"))
	if saved.Code != 200 || calls != 1 || v.tests != 1 || v.saves != 0 ||
		!strings.Contains(providerCard(t, saved.Body.String(), "saved"), `aria-label="この端末の今回の取得結果を見る"`) ||
		strings.Contains(providerCard(t, saved.Body.String(), "compatible-2"), "今回の取得結果を見る") {
		t.Fatal("saved-profile test result belongs only to the saved card")
	}
}

type fakeManagedAIVault struct {
	state                         map[string]summary.ManagedInfo
	shows, saves, checks, deletes int
	failCheck                     bool
}

func (v *fakeManagedAIVault) Show(id string) (summary.ManagedInfo, error) {
	v.shows++
	info, ok := v.state[id]
	if !ok {
		return info, summary.ErrManagedMissing
	}
	return info, nil
}
func (v *fakeManagedAIVault) Save(id, revision, base, model, key string) (summary.ManagedInfo, error) {
	v.saves++
	old := v.state[id]
	if old.Revision != revision {
		return summary.ManagedInfo{}, summary.ErrManagedChanged
	}
	if key == "bad-secret" {
		return summary.ManagedInfo{}, errors.New("fixture-private-error")
	}
	info := summary.ManagedInfo{SavedInfo: summary.SavedInfo{Base: base, Model: model}, Revision: revision + "r"}
	v.state[id] = info
	return info, nil
}
func (v *fakeManagedAIVault) Check(_ context.Context, id, revision string) (summary.ManagedInfo, []string, error) {
	v.checks++
	info := v.state[id]
	if info.Revision != revision {
		return summary.ManagedInfo{}, nil, summary.ErrManagedChanged
	}
	if v.failCheck {
		return info, nil, errors.New("fixture-provider-private-error")
	}
	return info, []string{info.Model}, nil
}

func (v *fakeManagedAIVault) Delete(id, revision string) error {
	v.deletes++
	if v.state[id].Revision != revision {
		return summary.ErrManagedChanged
	}
	delete(v.state, id)
	return nil
}

func TestAISettingsManagedCardOwnSaveAndCheckFlow(t *testing.T) {
	v := &fakeManagedAIVault{state: map[string]summary.ManagedInfo{}}
	legacy := new(fakeAIVault)
	h := new(Server).aiHandlerWithManaged(aiTestProfiles, func(context.Context, string) ([]string, error) {
		t.Fatal("unexpected environment-provider request")
		return nil, nil
	}, legacy, v)
	handle := func(method, body string) *httptest.ResponseRecorder {
		t.Helper()
		w := httptest.NewRecorder()
		h.ServeHTTP(w, aiRequest(method, body))
		return w
	}
	page := handle("GET", "")
	if page.Code != 200 || v.shows+v.saves+v.checks != 0 || legacy.reads != 0 {
		t.Fatal("GET must not read vault or make external calls")
	}
	if !strings.Contains(providerCard(t, page.Body.String(), "managed-1"), `value="managed-1"`) ||
		!strings.Contains(providerCard(t, page.Body.String(), "managed-2"), `value="managed-2"`) ||
		!strings.Contains(providerCard(t, page.Body.String(), "managed-1"), "端末管理 1") {
		t.Fatal("two distinct managed cards required")
	}
	const token = "csrf_token=test-token&"
	w := handle("POST", token+"action=managed-show&slot=managed-1")
	if w.Code != 200 || v.shows != 1 || !strings.Contains(w.Body.String(), `id="managed-selection-heading"`) ||
		!strings.Contains(w.Body.String(), `name="slot" value="managed-1"`) {
		t.Fatal("show should open only A's dedicated form")
	}
	w = handle("POST", token+"action=managed-save&slot=managed-1&revision=&base=https://a.example/v1&model=a-model&key=fixture-a-secret")
	if w.Code != 200 || v.saves != 1 || v.checks != 0 || v.state["managed-1"].Model != "a-model" ||
		strings.Contains(w.Body.String(), "fixture-a-secret") || !strings.Contains(w.Body.String(), `name="revision" value="r"`) {
		t.Fatal("save A must persist only A, show revision and not check or display key")
	}
	w = handle("POST", token+"action=managed-save&slot=managed-2&revision=&base=https://b.example/v1&model=b-model&key=fixture-b-secret")
	if w.Code != 200 || v.state["managed-1"].Model != "a-model" || v.state["managed-2"].Model != "b-model" {
		t.Fatal("save B must not override A")
	}
	w = handle("POST", token+"action=managed-test&slot=managed-1&revision=r")
	if w.Code != 200 || v.checks != 1 || !strings.Contains(w.Body.String(), "a-model") ||
		!strings.Contains(w.Body.String(), "生成可否は未確認") || !strings.Contains(providerCard(t, w.Body.String(), "managed-1"), "今回取得成功") || !strings.Contains(providerCard(t, w.Body.String(), "managed-1"), "今回の結果を見る") ||
		!strings.Contains(w.Body.String(), "ai generate --provider managed-1 --model a-model --public") ||
		strings.Contains(providerCard(t, w.Body.String(), "managed-2"), "今回の結果を見る") {
		t.Fatal("explicit result should bind only A's checked saved revision")
	}
	v.failCheck = true
	w = handle("POST", token+"action=managed-test&slot=managed-1&revision=r")
	if w.Code != 200 || v.state["managed-1"].Revision != "r" || !strings.Contains(w.Body.String(), `name="revision" value="r"`) || strings.Contains(w.Body.String(), "fixture-provider-private-error") || !strings.Contains(providerCard(t, w.Body.String(), "managed-1"), "今回取得失敗") || strings.Contains(providerCard(t, w.Body.String(), "managed-1"), "今回の結果を見る") {
		t.Fatal("failed current check must leave the saved form available with no success badge or private error")
	}
	v.failCheck = false
	w = handle("POST", token+"action=managed-save&slot=managed-1&revision=r&base=https://a.example/v1&model=a-model&key=fixture-a-rotated")
	if w.Code != 200 || v.state["managed-1"].Revision != "rr" || v.checks != 2 {
		t.Fatal("key-only save must advance without checks")
	}
	w = handle("POST", token+"action=managed-test&slot=managed-1&revision=r")
	if w.Code != 200 || strings.Contains(providerCard(t, w.Body.String(), "managed-1"), "今回の結果を見る") || !strings.Contains(w.Body.String(), "設定が変更") {
		t.Fatal("stale check must not be marked successful")
	}
	for _, body := range []string{
		token + "action=managed-show&slot=arbitrary",
		token + "action=managed-show&slot=managed-1&slot=managed-2",
		token + "action=managed-test&slot=managed-1&revision=rr&url=https://third.example",
	} {
		w = handle("POST", body)
		if w.Code != 400 {
			t.Fatalf("invalid request accepted: %d", w.Code)
		}
	}
	w = handle("POST", token+"action=managed-delete&slot=managed-1&revision=r")
	if w.Code != 200 || v.state["managed-1"].Revision != "rr" || !strings.Contains(w.Body.String(), "設定が変更") {
		t.Fatal("stale delete must be rejected")
	}
	w = handle("POST", token+"action=managed-delete&slot=managed-1&revision=rr")
	if w.Code != 200 || v.state["managed-1"].Revision != "" || v.state["managed-2"].Model != "b-model" || !strings.Contains(w.Body.String(), "削除しました") {
		t.Fatal("delete must affect only A")
	}
	if legacy.reads+legacy.saves+legacy.tests+legacy.deletes != 0 {
		t.Fatal("managed flow must not use legacy vault")
	}
}
