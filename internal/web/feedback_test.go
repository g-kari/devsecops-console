package web

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"
)

type feedbackFake struct {
	calls      int
	submission FeedbackSubmission
	err        error
}

func (f *feedbackFake) SubmitFeedback(_ context.Context, s FeedbackSubmission) (string, error) {
	f.calls++
	f.submission = s
	return "TEST-001", f.err
}

func TestFeedbackExplicitPreviewSubmission(t *testing.T) {
	s, _ := newFindingsAPITestServer(t)
	fake := &feedbackFake{}
	s.SetFeedbackSender(fake, "Synthetic project")
	h := s.Handler()
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "/feedback", nil))
	if w.Code != 200 || !strings.Contains(w.Body.String(), "ご意見") || fake.calls != 0 {
		t.Fatalf("GET=%d calls=%d", w.Code, fake.calls)
	}
	var cookie *http.Cookie
	for _, c := range w.Result().Cookies() {
		if c.Name == "csrf_token" {
			cookie = c
		}
	}
	if cookie == nil {
		t.Fatal("missing CSRF")
	}
	form := url.Values{"csrf_token": {cookie.Value}, "category": {"ux"}, "rating": {"2"}, "title": {"検索が難しい"}, "description": {"検索の導線を改善したい"}}
	post := func(values url.Values) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", "/feedback", strings.NewReader(values.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.AddCookie(cookie)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	preview := post(form)
	if !strings.Contains(preview.Body.String(), "送信内容を確認") || fake.calls != 0 {
		t.Fatalf("preview=%d calls=%d", preview.Code, fake.calls)
	}
	ids := regexp.MustCompile(`name="request_id" value="([a-f0-9]{32})"`).FindStringSubmatch(preview.Body.String())
	if len(ids) != 2 {
		t.Fatalf("preview ID missing: %s", preview.Body.String())
	}
	form.Set("confirm", "yes")
	form.Set("request_id", "test-invalid-id")
	if w := post(form); w.Code != 409 || fake.calls != 0 {
		t.Fatalf("invalid ID=%d calls=%d", w.Code, fake.calls)
	}
	form.Set("request_id", ids[1])
	form.Set("title", "tampered after preview")
	if w := post(form); w.Code != 200 || !strings.Contains(w.Body.String(), "依頼参照：TEST-001") || fake.calls != 1 {
		t.Fatalf("submit=%d calls=%d", w.Code, fake.calls)
	}
	if fake.submission.Title != "検索が難しい" || fake.submission.Rating != "2" || fake.submission.Description != "検索の導線を改善したい" {
		t.Fatalf("unexpected fields: %#v", fake.submission)
	}
	if w := post(form); w.Code != 409 || fake.calls != 1 {
		t.Fatalf("duplicate=%d calls=%d", w.Code, fake.calls)
	}
	form.Del("confirm")
	preview = post(form)
	ids = regexp.MustCompile(`name="request_id" value="([a-f0-9]{32})"`).FindStringSubmatch(preview.Body.String())
	if len(ids) != 2 {
		t.Fatal("missing second preview")
	}
	form.Set("confirm", "yes")
	form.Set("request_id", ids[1])
	fake.err = errors.New("PRIVATE connector details")
	if w := post(form); w.Code != 502 || strings.Contains(w.Body.String(), "PRIVATE connector details") || !strings.Contains(w.Body.String(), "検索の導線を改善したい") || !strings.Contains(w.Body.String(), ids[1]) || strings.Contains(w.Body.String(), `action="/feedback"`) {
		t.Fatalf("failure=%d", w.Code)
	}
}

type seederClientFake struct {
	got   SeederCreateRequest
	calls int
}

func (f *seederClientFake) CreateRequest(_ context.Context, p SeederCreateRequest) (string, error) {
	f.got = p
	f.calls++
	return "request-fixture", nil
}
func TestSeederFeedbackMapsRequestNotTask(t *testing.T) {
	fake := &seederClientFake{}
	sender, err := NewSeederFeedbackSender(fake, "project-fixture")
	if err != nil {
		t.Fatal(err)
	}
	id, err := sender.SubmitFeedback(context.Background(), FeedbackSubmission{RequestID: "preview-id", Category: "ux", Rating: "4", Title: "改善", Description: "<private> ![image](file)"})
	if err != nil || id != "request-fixture" || fake.calls != 1 {
		t.Fatalf("result: %s %v %d", id, err, fake.calls)
	}
	if fake.got.ProjectID != "project-fixture" || fake.got.Title != "改善" || fake.got.Priority != "medium" || strings.Contains(fake.got.Description, "<private>") || strings.Contains(fake.got.Description, "![image](file)") || !strings.Contains(fake.got.Description, "preview-id") {
		t.Fatalf("unexpected request: %#v", fake.got)
	}
	if _, err := NewSeederFeedbackSender(fake, " "); err == nil {
		t.Fatal("blank destination accepted")
	}
}
func TestFeedbackDisabledAndImageNeverSubmitted(t *testing.T) {
	s, _ := newFindingsAPITestServer(t)
	w := findingsAPIRequest(t, s, "GET", "/feedback", 200)
	body := w.Body.String()
	if !strings.Contains(body, "連携未設定") || !strings.Contains(body, "画像は送信しません") || strings.Contains(body, `name="feedback-image"`) || strings.Contains(body, `enctype="multipart/form-data"`) {
		t.Fatal("disabled state or image contract missing")
	}
	if !strings.Contains(body, "createImageBitmap(file)") || !strings.Contains(body, "context.drawImage(bitmap") || strings.Contains(body, "URL.createObjectURL") || strings.Contains(body, "img.src=") || !strings.Contains(body, "if(current===generation)") || strings.Contains(body, "FileReader") || strings.Contains(body, "readAsDataURL") {
		t.Fatal("image should stay in browser canvas without a URL assignment")
	}
}

func TestFeedbackRejectsCrossOriginAndMissingCSRF(t *testing.T) {
	s, _ := newFindingsAPITestServer(t)
	fake := &feedbackFake{}
	s.SetFeedbackSender(fake, "fixture")
	h := s.Handler()
	for _, origin := range []string{"https://external.invalid", ""} {
		r := httptest.NewRequest("POST", "/feedback", strings.NewReader("confirm=yes"))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if origin != "" {
			r.Header.Set("Origin", origin)
			r.Header.Set("Sec-Fetch-Site", "cross-site")
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != 403 || fake.calls != 0 {
			t.Fatalf("origin=%q status=%d calls=%d", origin, w.Code, fake.calls)
		}
	}
}

func TestFeedbackSettingsNavigationAndResponsiveMarkup(t *testing.T) {
	s, _, _ := newTestServer(t)
	settings := findingsAPIRequest(t, s, "GET", "/settings", 200).Body.String()
	if !strings.Contains(settings, `href="/feedback" class="btn btn-ghost interactive-scale">ご意見・改善提案</a>`) {
		t.Fatal("settings feedback entry missing")
	}
	page := findingsAPIRequest(t, s, "GET", "/feedback", 200).Body.String()
	if !strings.Contains(page, `href="/settings">設定に戻る</a>`) || !strings.Contains(page, `href="/settings" aria-current="page"`) {
		t.Fatal("settings return/navigation missing")
	}
	if !strings.Contains(page, `style="max-width:100%;max-height:400px;object-fit:contain"`) || !strings.Contains(page, `.update-notes { white-space: pre-wrap; overflow-wrap: anywhere;`) {
		t.Fatal("responsive image/text constraints missing")
	}
}

func TestFeedbackRoutineReadPrunesOnlyExpiredDrafts(t *testing.T) {
	s, _ := newFindingsAPITestServer(t)
	s.feedback.drafts = map[string]feedbackDraft{
		"expired": {expires: time.Now().Add(-time.Minute)},
		"active":  {expires: time.Now().Add(time.Minute)},
	}
	findingsAPIRequest(t, s, "GET", "/feedback", 200)
	if _, ok := s.feedback.drafts["expired"]; ok {
		t.Fatal("expired feedback retained")
	}
	if _, ok := s.feedback.drafts["active"]; !ok {
		t.Fatal("active feedback removed")
	}
}
