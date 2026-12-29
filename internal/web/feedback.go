package web

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// FeedbackSubmission contains only explicitly entered text. Images and
// discovered console data cannot cross this provider boundary.
type FeedbackSubmission struct {
	RequestID   string
	Category    string
	Rating      string
	Title       string
	Description string
}

// FeedbackSender is the boundary for a configured, authorized project.
// Implementations must reconcile uncertain outcomes using RequestID, must
// never retry an ambiguous submission automatically, and return a verified request reference.
type FeedbackSender interface {
	SubmitFeedback(context.Context, FeedbackSubmission) (string, error)
}

type feedbackDraft struct {
	data    FeedbackSubmission
	owner   string
	expires time.Time
}
type feedbackState struct {
	mu          sync.Mutex
	sender      FeedbackSender
	destination string
	drafts      map[string]feedbackDraft
	generation  uint64
	localOnly   bool
}

const (
	feedbackConnectionNotChecked = "not_checked"
	feedbackConnectionChecked    = "checked"
	feedbackConnectionFailed     = "failed"
	feedbackConnectionRegistered = "registered"
	feedbackConnectionUncertain  = "uncertain"
)

type feedbackPage struct {
	Configured  bool
	Connection  string
	CSRF        string
	Destination string
	Enabled     bool
	Preview     bool
	Message     string
	Received    string
	Uncertain   bool
	Data        FeedbackSubmission
}

// SetFeedbackSender installs a provider already bound to the user's selected
// authorized destination. No provider is configured by default.
func (s *Server) SetFeedbackSender(sender FeedbackSender, destination string) {
	s.feedback.mu.Lock()
	defer s.feedback.mu.Unlock()
	s.feedback.sender = sender
	s.feedback.destination = strings.TrimSpace(destination)
	s.feedback.generation++
	s.feedback.drafts = nil // Never carry a preview across a destination change.
}

func (s *Server) registerFeedback(mux *http.ServeMux) {
	mux.HandleFunc("GET /feedback", s.handleFeedback)
	mux.Handle("POST /feedback", http.NewCrossOriginProtection().Handler(http.HandlerFunc(s.handleFeedback)))
}

func (s *Server) handleFeedback(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	page := feedbackPage{Connection: feedbackConnectionNotChecked}
	s.feedback.mu.Lock()
	for id, draft := range s.feedback.drafts {
		if !time.Now().Before(draft.expires) {
			delete(s.feedback.drafts, id)
		}
	}
	page.Destination = s.feedback.destination
	page.Configured = s.feedback.sender != nil && page.Destination != ""
	page.Enabled = page.Configured
	generation := s.feedback.generation
	provider := s.feedback.sender
	localOnly := s.feedback.localOnly
	s.feedback.mu.Unlock()
	if localOnly && !feedbackLocalRequest(r) {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}
	render := func(status int) {
		page.CSRF = issueCSRF(w, r)
		if status != 200 {
			w.WriteHeader(status)
		}
		s.render(w, r, "feedback.html", page)
	}
	if r.Method == http.MethodGet {
		render(200)
		return
	}
	// The existing protected remote policy does not authorize external submission.
	// The route remains unmapped there; only the existing local console can use it.
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	if !validCSRF(w, r) {
		return
	}
	if r.Header.Get("Content-Type") != "application/x-www-form-urlencoded" {
		http.Error(w, "Invalid feedback form", 400)
		return
	}
	owner := r.PostForm.Get("csrf_token")
	if r.PostForm.Get("confirm") == "yes" {
		id := r.PostForm.Get("request_id")
		s.feedback.mu.Lock()
		draft, ok := s.feedback.drafts[id]
		sender := s.feedback.sender
		configured := sender != nil && s.feedback.destination != ""
		if ok && draft.owner == owner && time.Now().Before(draft.expires) && configured {
			delete(s.feedback.drafts, id)
		} else {
			ok = false
		}
		s.feedback.mu.Unlock()
		if !ok {
			page.Message = "確認済みの下書きがありません。再送せず、登録状況を確認してください。"
			render(409)
			return
		}
		page.Data = draft.data
		ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
		defer cancel()
		ref, err := sender.SubmitFeedback(ctx, draft.data)
		if errors.Is(err, errSeederCapability) {
			page.Connection = feedbackConnectionFailed
			page.Enabled = false
			page.Message = "送信直前の接続確認で依頼受付を確認できませんでした。送信していません。"
			render(503)
			return
		}
		if err != nil || strings.TrimSpace(ref) == "" || utf8.RuneCountInString(ref) > 128 {
			page.Message = "登録結果を確認できませんでした。二重登録を防ぐため自動再送しません。Seederの登録状況を確認してください。"
			page.Uncertain = true
			page.Connection = feedbackConnectionUncertain
			render(502)
			return
		}
		page.Received = ref
		page.Connection = feedbackConnectionRegistered
		page.Data = FeedbackSubmission{}
		render(200)
		return
	}
	page.Data = FeedbackSubmission{
		Category: r.PostForm.Get("category"), Rating: r.PostForm.Get("rating"),
		Title: strings.TrimSpace(r.PostForm.Get("title")), Description: strings.TrimSpace(r.PostForm.Get("description")),
	}
	d := page.Data
	if (d.Category != "ux" && d.Category != "bug" && d.Category != "feature" && d.Category != "other") ||
		(d.Rating != "1" && d.Rating != "2" && d.Rating != "3" && d.Rating != "4" && d.Rating != "5") ||
		d.Title == "" || utf8.RuneCountInString(d.Title) > 120 || d.Description == "" || utf8.RuneCountInString(d.Description) > 4000 ||
		!utf8.ValidString(d.Title) || !utf8.ValidString(d.Description) {
		page.Message = "分類、評価（1〜5）、件名（120文字以内）、詳細（4000文字以内）を入力してください。"
		render(400)
		return
	}
	page.Preview = true
	// A disabled provider still permits reviewing text, never falsely claims submission.
	if !page.Enabled {
		render(200)
		return
	}
	if check, ok := provider.(interface{ CheckFeedbackCapability(context.Context) error }); ok {
		ctx, cancel := context.WithTimeout(r.Context(), 12*time.Second)
		err := check.CheckFeedbackCapability(ctx)
		cancel()
		if err != nil {
			page.Enabled = false
			page.Connection = feedbackConnectionFailed
			page.Message = "Seederの依頼受付に接続できません。権限・create-request対応を確認してください。送信していません。"
			render(503)
			return
		}
		// Some authorized sender adapters accept preview without implementing
		// a live capability check. Do not present that as verified access.
		if support, ok := provider.(interface{ feedbackCapabilityCheckSupported() bool }); !ok || support.feedbackCapabilityCheckSupported() {
			page.Connection = feedbackConnectionChecked
		}
	}
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		page.Message = "確認用IDの準備に失敗しました。"
		page.Preview = false
		render(503)
		return
	}
	d.RequestID = hex.EncodeToString(b[:])
	page.Data = d
	s.feedback.mu.Lock()
	if s.feedback.generation != generation || s.feedback.destination != page.Destination || s.feedback.sender == nil {
		s.feedback.mu.Unlock()
		page.Message = "送信先が変更されました。再度内容を確認してください。"
		page.Connection = feedbackConnectionNotChecked
		page.Preview = false
		render(409)
		return
	}
	if s.feedback.drafts == nil {
		s.feedback.drafts = make(map[string]feedbackDraft)
	}
	now := time.Now()
	for id, draft := range s.feedback.drafts {
		if !now.Before(draft.expires) {
			delete(s.feedback.drafts, id)
		}
	}
	if len(s.feedback.drafts) >= 64 {
		s.feedback.mu.Unlock()
		page.Message = "確認待ちの下書きが多いため、時間を置いてください。"
		page.Preview = false
		render(503)
		return
	}
	s.feedback.drafts[d.RequestID] = feedbackDraft{data: d, owner: owner, expires: now.Add(10 * time.Minute)}
	s.feedback.mu.Unlock()
	render(200)
}

// The credential-bearing local feedback route must reject nonlocal request
// origins/hosts even if a browser reaches loopback through DNS rebinding.
// Do not trust any forwarded headers.
func feedbackLocalRequest(r *http.Request) bool {
	remote, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil || !net.ParseIP(remote).IsLoopback() {
		return false
	}
	host := r.Host
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	if host == "[::1]" {
		host = "::1"
	}
	return host == "localhost" || net.ParseIP(host).IsLoopback()
}
