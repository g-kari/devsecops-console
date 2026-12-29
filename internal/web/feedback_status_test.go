package web

import (
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
)

func feedbackStatusPage(t *testing.T, s *Server) (*httptest.ResponseRecorder, func(url.Values) *httptest.ResponseRecorder, url.Values) {
	t.Helper()
	h := s.Handler()
	get := httptest.NewRecorder()
	h.ServeHTTP(get, httptest.NewRequest("GET", "/feedback", nil))
	for _, v := range get.Result().Cookies() {
		if v.Name != "csrf_token" {
			continue
		}
		cookie := v
		post := func(values url.Values) *httptest.ResponseRecorder {
			req := httptest.NewRequest("POST", "/feedback", strings.NewReader(values.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.AddCookie(cookie)
			w := httptest.NewRecorder()
			h.ServeHTTP(w, req)
			return w
		}
		return get, post, url.Values{"csrf_token": {cookie.Value}, "category": {"ux"}, "rating": {"5"}, "title": {"fixture title"}, "description": {"fixture text"}}
	}
	t.Fatal("CSRF cookie missing")
	return nil, nil, nil
}

func assertFeedbackStatus(t *testing.T, w *httptest.ResponseRecorder, code int, configuration, connection string, confirm bool) {
	t.Helper()
	body := w.Body.String()
	if w.Code != code || !strings.Contains(body, `data-feedback-configuration="`+configuration+`"`) || !strings.Contains(body, `data-feedback-connection="`+connection+`"`) || strings.Contains(body, `name="confirm" value="yes"`) != confirm {
		t.Fatalf("status %d want %d; configuration=%s connection=%s confirm=%t", w.Code, code, configuration, connection, confirm)
	}
	if configuration == "configured" && (strings.Contains(body, "Seeder連携未設定") || !strings.Contains(body, "fixture-project")) {
		t.Fatal("configured destination incorrectly represented")
	}
}

func TestFeedbackConfiguredStatusSeparatesCapabilityAndConfirmation(t *testing.T) {
	s, _ := newFindingsAPITestServer(t)
	fixture := &feedbackMCPFixture{}
	client := newFeedbackMCPFixture(t, fixture)
	sender, err := NewSeederFeedbackSender(client, "fixture-project")
	if err != nil {
		t.Fatal(err)
	}
	s.SetFeedbackSender(sender, "fixture-project")
	get, post, form := feedbackStatusPage(t, s)
	assertFeedbackStatus(t, get, 200, "configured", "not_checked", false)
	if len(fixture.methods) != 0 {
		t.Fatal("GET contacted provider")
	}
	fixture.listMode = "missing"
	fail := post(form)
	assertFeedbackStatus(t, fail, 503, "configured", "failed", false)
	if strings.Contains(fail.Body.String(), `name="request_id"`) || strings.Contains(strings.Join(fixture.methods, ","), "tools/call") {
		t.Fatal("failed preflight allowed submission")
	}
	fixture.listMode = ""
	fixture.methods = nil
	preview := post(form)
	assertFeedbackStatus(t, preview, 200, "configured", "checked", true)
	if strings.Contains(strings.Join(fixture.methods, ","), "tools/call") {
		t.Fatal("preview wrote")
	}
	id := regexp.MustCompile(`name="request_id" value="([a-f0-9]{32})"`).FindStringSubmatch(preview.Body.String())
	if len(id) != 2 {
		t.Fatal("missing draft")
	}
	confirmForm := url.Values{"csrf_token": form["csrf_token"], "confirm": {"yes"}, "request_id": {id[1]}}
	fixture.listMode = "missing"
	fixture.methods = nil
	w := post(confirmForm)
	assertFeedbackStatus(t, w, 503, "configured", "failed", false)
	if strings.Contains(strings.Join(fixture.methods, ","), "tools/call") {
		t.Fatal("confirmation failure wrote")
	}
	fixture.methods = nil
	assertFeedbackStatus(t, post(confirmForm), 409, "configured", "not_checked", false)
	if len(fixture.methods) != 0 {
		t.Fatal("consumed draft submitted again")
	}
	fixture.listMode = ""
	preview = post(form)
	id = regexp.MustCompile(`name="request_id" value="([a-f0-9]{32})"`).FindStringSubmatch(preview.Body.String())
	if len(id) != 2 {
		t.Fatal("missing fresh draft")
	}
	confirmForm.Set("request_id", id[1])
	w = post(confirmForm)
	assertFeedbackStatus(t, w, 200, "configured", "registered", false)
	if !strings.Contains(w.Body.String(), fixtureRequestID) {
		t.Fatal("receipt missing")
	}
	preview = post(form)
	id = regexp.MustCompile(`name="request_id" value="([a-f0-9]{32})"`).FindStringSubmatch(preview.Body.String())
	if len(id) != 2 {
		t.Fatal("missing final draft")
	}
	confirmForm.Set("request_id", id[1])
	fixture.callMode = "unknown"
	fixture.methods = nil
	w = post(confirmForm)
	assertFeedbackStatus(t, w, 502, "configured", "uncertain", false)
	if !strings.Contains(w.Body.String(), "登録結果は未確認") || !strings.Contains(w.Body.String(), id[1]) || strings.Contains(w.Body.String(), `action="/feedback"`) || strings.Count(strings.Join(fixture.methods, ","), "tools/call") != 1 {
		t.Fatal("uncertain result must keep reconciliation ID without another submission")
	}
	fixture.methods = nil
	assertFeedbackStatus(t, post(confirmForm), 409, "configured", "not_checked", false)
	if len(fixture.methods) != 0 {
		t.Fatal("uncertain draft replayed")
	}
}

func TestFeedbackUnconfiguredAndUncheckedSenderDoNotClaimVerification(t *testing.T) {
	s, _ := newFindingsAPITestServer(t)
	get, post, form := feedbackStatusPage(t, s)
	assertFeedbackStatus(t, get, 200, "unconfigured", "not_checked", false)
	assertFeedbackStatus(t, post(form), 200, "unconfigured", "not_checked", false)
	client := &seederClientFake{}
	sender, err := NewSeederFeedbackSender(client, "fixture-project")
	if err != nil {
		t.Fatal(err)
	}
	s.SetFeedbackSender(sender, "fixture-project")
	get, post, form = feedbackStatusPage(t, s)
	assertFeedbackStatus(t, get, 200, "configured", "not_checked", false)
	assertFeedbackStatus(t, post(form), 200, "configured", "not_checked", true)
	if client.calls != 0 {
		t.Fatal("unchecked preview wrote")
	}
}

func TestFeedbackConfiguredPreflightFailureKeepsDestination(t *testing.T) {
	s, _ := newFindingsAPITestServer(t)
	fixture := &feedbackMCPFixture{listMode: "missing"}
	client := newFeedbackMCPFixture(t, fixture)
	sender, err := NewSeederFeedbackSender(client, "fixture-project")
	if err != nil {
		t.Fatal(err)
	}
	s.SetFeedbackSender(sender, "fixture-project")
	_, post, form := feedbackStatusPage(t, s)
	w := post(form)
	if w.Code != 503 || strings.Contains(w.Body.String(), "Seeder連携未設定") || !strings.Contains(w.Body.String(), "fixture-project") || strings.Contains(w.Body.String(), `name="request_id"`) {
		t.Fatalf("configured preflight failure displayed as unconfigured; status=%d", w.Code)
	}
}
