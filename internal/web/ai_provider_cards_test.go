package web

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// providerCard extracts the article for one fixture ID rather than matching
// unrelated text in the settings guide or model result area.
func providerCard(t *testing.T, html, id string) string {
	t.Helper()
	start := strings.Index(html, `id="ai-profile-`+id+`"`)
	if start < 0 {
		t.Fatalf("provider card %q missing", id)
	}
	card := html[start:]
	end := strings.Index(card, "</article>")
	if end < 0 {
		t.Fatalf("provider card %q has no closing article", id)
	}
	return card[:end]
}

func TestAIProviderCardsShowEveryProfileWithoutCallingOrSaving(t *testing.T) {
	v := new(fakeAIVault)
	calls := 0
	h := new(Server).aiHandler(aiTestProfiles, func(context.Context, string) ([]string, error) {
		calls++
		return nil, errors.New("unexpected provider request")
	}, v)

	w := httptest.NewRecorder()
	h.ServeHTTP(w, aiRequest("GET", ""))
	if w.Code != http.StatusOK || w.Header().Get("Cache-Control") != "no-store" ||
		calls != 0 || v.saves != 0 || v.reads != 0 || v.tests != 0 || v.deletes != 0 {
		t.Fatal("opening the provider list must only render local profile metadata")
	}
	html := w.Body.String()
	hermes := providerCard(t, html, "hermes")
	unconfigured := providerCard(t, html, "compatible")
	configured := providerCard(t, html, "compatible-2")
	if !strings.Contains(hermes, "既定の接続先") || !strings.Contains(hermes, "未確認") ||
		!strings.Contains(hermes, `name="profile" value="hermes"`) {
		t.Fatal("Hermes default does not establish a successful connection")
	}
	if !strings.Contains(unconfigured, "未設定") || !strings.Contains(unconfigured, "DEVSECOPS_AI_BASE_URL") ||
		strings.Contains(unconfigured, `name="profile"`) || strings.Contains(unconfigured, "<form") {
		t.Fatal("unset profile requires instructions, not an active list request")
	}
	if !strings.Contains(configured, "URL 設定あり") || !strings.Contains(configured, "未確認") ||
		!strings.Contains(configured, `name="profile" value="compatible-2"`) ||
		!strings.Contains(configured, `name="csrf_token"`) {
		t.Fatal("URL presence and model check action must be distinct from verified connectivity")
	}
	if !strings.Contains(html, `href="#saved-heading"`) || !strings.Contains(html, "自動評価") ||
		w.Header().Get("Set-Cookie") != "" {
		t.Fatal("the local stored setting and evaluation are separate; GET must not persist a selection")
	}
}

func TestAIProviderCardsDistinguishPreviousAndCurrentModelList(t *testing.T) {
	v := new(fakeAIVault)
	calls := 0
	h := new(Server).aiHandler(aiTestProfiles, func(_ context.Context, id string) ([]string, error) {
		calls++
		if id != "compatible-2" {
			return nil, errors.New("fixture-provider-private-message")
		}
		return []string{"demo"}, nil
	}, v)

	w := httptest.NewRecorder()
	h.ServeHTTP(w, aiRequest("POST", "csrf_token=test-token&profile=compatible-2"))
	html := w.Body.String()
	if w.Code != http.StatusOK || calls != 1 || !strings.Contains(providerCard(t, html, "compatible-2"), "今回取得成功") ||
		!strings.Contains(providerCard(t, html, "hermes"), "未確認") ||
		!strings.Contains(html, "生成可否は未確認") ||
		!strings.Contains(w.Header().Get("Set-Cookie"), lastAIProfile+"=compatible-2") {
		t.Fatal("only the explicitly checked card has current results; generation remains unverified")
	}

	r := aiRequest("POST", "csrf_token=test-token&profile=hermes")
	r.AddCookie(&http.Cookie{Name: lastAIProfile, Value: "compatible-2"})
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	html = w.Body.String()
	if w.Code != http.StatusOK || calls != 2 ||
		!strings.Contains(providerCard(t, html, "hermes"), "今回取得失敗") ||
		!strings.Contains(providerCard(t, html, "compatible-2"), "前回取得") ||
		!strings.Contains(providerCard(t, html, "compatible-2"), "未確認") ||
		strings.Contains(html, "fixture-provider-private-message") || w.Header().Get("Set-Cookie") != "" ||
		v.saves != 0 || v.reads != 0 || v.deletes != 0 || v.tests != 0 {
		t.Fatal("a failed check must not misrepresent old model-list results, leak errors or change saved settings")
	}
}

func TestAIProviderCardsUseDedicatedResponsiveGridAndShowResultsBeforeSavedForm(t *testing.T) {
	h := new(Server).aiHandler(aiTestProfiles, func(context.Context, string) ([]string, error) {
		return []string{"demo"}, nil
	}, new(fakeAIVault))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, aiRequest("GET", ""))
	html := w.Body.String()
	if !strings.Contains(html, `class="ai-provider-grid"`) ||
		!strings.Contains(html, `class="ai-provider-card"`) ||
		!strings.Contains(html, ".ai-provider-grid { grid-template-columns: minmax(0, 1fr); }") {
		t.Fatal("provider cards must have their own responsive grid with a narrow-screen single-column rule")
	}

	w = httptest.NewRecorder()
	h.ServeHTTP(w, aiRequest("POST", "csrf_token=test-token&profile=compatible-2"))
	html = w.Body.String()
	result := strings.Index(html, `<h2 id="models-heading"`)
	saved := strings.Index(html, `<h2 id="saved-heading"`)
	if w.Code != http.StatusOK || result < 0 || saved < 0 || result >= saved {
		t.Fatal("model list result must be shown before the separate saved-settings form")
	}

	w = httptest.NewRecorder()
	h.ServeHTTP(w, aiRequest("POST", "csrf_token=test-token&action=save&base=https://fixture.example&model=demo&key=fixture-secret"))
	html = w.Body.String()
	notice := strings.Index(html, "この端末に保存しました")
	profiles := strings.Index(html, `<h2 id="profiles-heading"`)
	if w.Code != http.StatusOK || notice < 0 || profiles < 0 || notice >= profiles || strings.Count(html, "この端末に保存しました") != 1 {
		t.Fatal("saved-setting feedback must be immediately visible, without duplicate feedback")
	}
}
