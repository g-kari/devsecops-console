package web

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"fmt"
	"html/template"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/config"
	"github.com/g-kari/dependabot-alert-notice/internal/enrichmentrefresh"
	"github.com/g-kari/dependabot-alert-notice/internal/feed"
	"github.com/g-kari/dependabot-alert-notice/internal/merger"
	"github.com/g-kari/dependabot-alert-notice/internal/policy"
	"github.com/g-kari/dependabot-alert-notice/internal/queue"
	"github.com/g-kari/dependabot-alert-notice/internal/risk"
	"github.com/g-kari/dependabot-alert-notice/internal/store"
	"github.com/g-kari/dependabot-alert-notice/internal/updater"
	"github.com/yuin/goldmark/v2/parser"
	"github.com/yuin/goldmark/v2/renderer/html"
)

//go:embed templates/*.html static/*
var templateFS embed.FS

type Server struct {
	feedback                 feedbackState
	proofs                   *store.ProofSet
	updates                  *updater.Monitor
	consoleNow               func() time.Time // Fixed clock for snapshot rendering and settings history.
	manualRefreshMu          sync.RWMutex
	manualRefreshController  *enrichmentrefresh.ManualController
	port                     int
	address                  string
	store                    *store.Store
	merger                   merger.Interface
	server                   *http.Server
	cfg                      *config.Config
	cfgPath                  string
	cfgMu                    sync.RWMutex
	pollFn                   func()
	isPolling                bool
	pollingMu                sync.Mutex
	jobQueue                 *queue.Queue
	feedMu                   sync.Mutex
	feedRefreshing           bool
	fetchFeed                func(context.Context, string, feed.FetchOptions) (feed.FetchResult, error)
	feedConfigChanged        chan struct{}
	riskConfigChanged        chan struct{}
	riskWorker               *risk.Worker
	repositoryPolicy         *policy.Guard
	appCtx                   context.Context
	codexAuth                codexAuthClient
	onEvaluatorConfigChanged func(config.Config)
}

func New(cfg *config.Config, cfgPath string, s *store.Store, m merger.Interface) *Server {
	srv := &Server{
		port:              cfg.Web.Port,
		address:           cfg.Web.ListenAddress(),
		store:             s,
		merger:            m,
		cfg:               cfg,
		cfgPath:           cfgPath,
		feedConfigChanged: make(chan struct{}, 1),
		riskConfigChanged: make(chan struct{}, 1),
		fetchFeed:         feed.FetchWithCache,
		codexAuth:         &cliCodexAuth{},
	}
	srv.riskWorker = risk.NewWorker(s, riskSettingsSource{server: srv})
	srv.repositoryPolicy = policy.NewGuard(riskSettingsSource{server: srv}.Snapshot)
	if guarded, ok := m.(interface{ SetRepositoryPolicy(*policy.Guard) }); ok {
		guarded.SetRepositoryPolicy(srv.repositoryPolicy)
	}
	return srv
}

// SetPollFn はWebUIから手動ポーリングを実行するための関数をセットする
func (s *Server) SetPollFn(fn func()) {
	s.pollFn = fn
}

// SetQueue はJobQueueをサーバーにセットする
func (s *Server) SetQueue(q *queue.Queue) {
	s.jobQueue = q
}

// SetEvaluatorConfigChanged は設定保存後に評価先を切り替えるコールバックを登録する。
func (s *Server) SetEvaluatorConfigChanged(fn func(config.Config)) {
	s.onEvaluatorConfigChanged = fn
}

//go:embed slack-app.yaml
var slackAppManifest string

// templateFuncs はテンプレートで使用するカスタム関数
var templateFuncs = template.FuncMap{
	"slackManifest": func() string { return slackAppManifest },
	"mul100":        func(v float64) float64 { return v * 100 },
	"sub":           func(a, b int) int { return a - b },
	"oneBased":      func(index int) int { return index + 1 },
	"rssResultID":   rssResultID,
	"rssDeleteIDs":  rssDeleteIDs,
	// joinStrings はスライスをセパレータで結合する
	"joinStrings":       strings.Join,
	"riskPriorityLabel": riskPriorityLabel,
	"riskStatusLabel":   riskStatusLabel,
	// topContributor はコントリビューター一覧の先頭を返す（空なら空文字列）
	"topContributor": func(cs []string) string {
		if len(cs) == 0 {
			return ""
		}
		return cs[0]
	},
	// contributorsSummary は最大5件を表示し、超えた場合は「他N名」を付ける
	"contributorsSummary": func(cs []string) string {
		if len(cs) == 0 {
			return ""
		}
		if len(cs) <= 5 {
			return strings.Join(cs, ", ")
		}
		return strings.Join(cs[:5], ", ") + fmt.Sprintf(" (他%d名)", len(cs)-5)
	},
	"markdown": func(s string) template.HTML {
		if s == "" {
			return ""
		}
		var buf bytes.Buffer
		source := []byte(s)
		// Keep parser and renderer state local to each request and retain the
		// default safe renderer: raw HTML and dangerous URLs are not enabled.
		doc := parser.New().Parse(source)
		if err := html.New().Render(&buf, source, doc); err != nil {
			return template.HTML(template.HTMLEscapeString(s))
		}
		return template.HTML(buf.String())
	},
}

// render はlayout.html + 指定ページテンプレートをペアでパースして実行する。
// 全ページを一度にParseすると{{define "content"}}が上書きされるため、ページごとに個別にパースする。
func (s *Server) render(w http.ResponseWriter, r *http.Request, page string, data any) {
	w.Header().Add("Vary", "Cookie")
	tmpl, err := template.New("").Funcs(pageTemplateFuncs(page, r)).ParseFS(templateFS, "templates/layout.html", "templates/"+page)
	if err != nil {
		slog.Error("テンプレートパース失敗", "page", page, "error", err)
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}
	if err := tmpl.ExecuteTemplate(w, "layout", data); err != nil {
		slog.Error("テンプレートレンダリング失敗", "page", page, "error", err)
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
	}
}

// Handler exposes the complete HTTP handler for integration tests and for
// embedders that provide their own listener/middleware.
func (s *Server) Handler() http.Handler {
	return s.serveRoutes(s.routes())
}

func (s *Server) routes() *http.ServeMux {
	mux := http.NewServeMux()
	s.registerTUI(mux)
	s.registerFindingsAPI(mux)
	registerOpenAPI(mux)
	s.registerFindingsConsole(mux)
	s.registerSecurityConsole(mux)
	s.registerAISettings(mux)
	s.registerFeedback(mux)
	mux.HandleFunc("GET /", s.handleDashboard)
	mux.HandleFunc("GET /alerts/{id}", s.handleDetail)
	mux.HandleFunc("POST /alerts/{id}/approve", s.handleApprove)
	mux.HandleFunc("POST /alerts/{id}/reject", s.handleReject)
	mux.HandleFunc("GET /logs", s.handleLogs)
	mux.HandleFunc("GET /reports/vulnerabilities", s.handleVulnerabilityReport)
	mux.HandleFunc("POST /reports/vulnerabilities/refresh", s.handleVulnerabilityRefresh)
	mux.HandleFunc("GET /api/logs-stream", s.handleLogsStream)
	mux.HandleFunc("GET /settings", s.handleSettings)
	mux.Handle("POST /settings/service-profiles/outage", http.NewCrossOriginProtection().Handler(http.HandlerFunc(s.handleProfileOutageSettings)))
	contextForm := http.NewCrossOriginProtection().Handler(http.HandlerFunc(s.handleFindingContext))
	for _, path := range []string{"/settings/finding-context/{id}", "/settings/finding-context/{id}/from-asset"} {
		mux.HandleFunc("GET "+path, s.handleFindingContext)
		mux.Handle("POST "+path, contextForm)
	}
	mux.HandleFunc("GET /settings/repositories", s.handleSettings)
	mux.HandleFunc("POST /settings", s.handleSettingsSave)
	mux.HandleFunc("POST /settings/appearance", handleAppearance)
	mux.Handle("POST /settings/test-notification", s.notificationTestHandler(&http.Client{
		Timeout:       8 * time.Second,
		Transport:     &http.Transport{DisableKeepAlives: true},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}))
	mux.HandleFunc("POST /settings/targets/add", s.handleTargetAdd)
	mux.HandleFunc("POST /settings/targets/{i}/delete", s.handleTargetDelete)
	mux.HandleFunc("POST /settings/targets/{i}/excludes/add", s.handleExcludeAdd)
	mux.HandleFunc("POST /settings/targets/{i}/excludes/{j}/delete", s.handleExcludeDelete)
	mux.HandleFunc("POST /settings/repositories/exclude", s.handleRepositoryExclude)
	mux.HandleFunc("POST /settings/repositories/include", s.handleRepositoryInclude)
	mux.HandleFunc("POST /settings/rss/add", s.handleRSSAdd)
	mux.HandleFunc("POST /settings/rss/{i}/edit", s.handleRSSEdit)
	mux.HandleFunc("POST /settings/rss/config", s.handleRSSConfig)
	mux.HandleFunc("POST /settings/rss/{i}/toggle", s.handleRSSToggle)
	mux.HandleFunc("POST /settings/rss/{i}/delete", s.handleRSSDelete)
	mux.HandleFunc("GET /settings/codex/status", s.handleCodexAuthStatus)
	mux.HandleFunc("POST /settings/codex/login", s.handleCodexLogin)
	mux.HandleFunc("GET /settings/updates", s.handleUpdates)
	mux.HandleFunc("GET /settings/connectivity", s.handleConnectivity)
	mux.HandleFunc("POST /api/connectivity-test", s.handleConnectivityTest)
	mux.HandleFunc("GET /api/connectivity-stream", s.handleConnectivityStream)
	mux.HandleFunc("POST /api/poll", s.handlePoll)
	mux.HandleFunc("POST /api/poll/repo", s.handlePollRepo)
	mux.HandleFunc("POST /api/poll/target/{i}", s.handlePollTarget)
	mux.HandleFunc("POST /api/evaluate/{id}", s.handleEnqueueEvaluate)
	mux.HandleFunc("GET /favicon.ico", func(w http.ResponseWriter, r *http.Request) {
		data, err := templateFS.ReadFile("static/favicon.ico")
		if err != nil {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "image/x-icon")
		w.Header().Set("Cache-Control", "public, max-age=86400")
		_, _ = w.Write(data)
	})
	return mux
}

func (s *Server) serveRoutes(mux *http.ServeMux) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, protected := r.Context().Value(webRequestKey{}).(webRequest); !protected {
			slog.Debug("HTTP", "method", r.Method, "path", r.URL.Path)
		}
		if nativeConsolePath(r.URL.Path) {
			if !s.nativeFindingsGET(w, r) {
				return
			}
		}
		if r.URL.Path == "/security" {
			// Do not queue a speculative aggregate behind a settings writer or
			// serve its empty response to a subsequent, intentional navigation.
			w.Header().Add("Vary", "Sec-Purpose, Purpose")
			if r.URL.RawQuery == "" && overviewPrefetch(r) {
				w.WriteHeader(http.StatusNoContent)
				return
			}
		}
		if r.Method == http.MethodPost && (r.URL.Path == "/reports/vulnerabilities/refresh" || r.URL.Path == "/settings/repositories/exclude" || r.URL.Path == "/settings/repositories/include" || r.URL.Path == "/settings/codex/login" || strings.HasPrefix(r.URL.Path, "/settings/rss/")) {
			if !validCSRF(w, r) {
				return
			}
		}
		if s.serveManualEnrichmentAPI(w, r) {
			return
		}
		scoped := s.withFindingScope(r)
		if scoped == nil {
			w.Header().Set("Retry-After", "1")
			if r.URL.Path == "/security" {
				s.overviewUnavailable(w, r, "監視設定を更新しています", "最新の監視対象を確認できませんでした。少し待ってから概要を再読み込みしてください。")
				return
			}
			http.Error(w, "監視設定を更新しています。少し待ってから再読み込みしてください。", http.StatusServiceUnavailable)
			return
		}
		mux.ServeHTTP(w, scoped)
	})
}

func issueCSRF(w http.ResponseWriter, r *http.Request) string {
	if auth, ok := r.Context().Value(webRequestKey{}).(webRequest); ok {
		return auth.session.token()
	}
	if cookie, err := r.Cookie("csrf_token"); err == nil && cookie.Value != "" {
		return cookie.Value
	}
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return ""
	}
	token := hex.EncodeToString(b)
	http.SetCookie(w, &http.Cookie{Name: "csrf_token", Value: token, Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode})
	return token
}

func validCSRF(w http.ResponseWriter, r *http.Request) bool {
	if auth, ok := r.Context().Value(webRequestKey{}).(webRequest); ok {
		// Protected dispatch consumed this form's session token before entry.
		if auth.submitted != "" && auth.submitted == r.PostForm.Get("csrf_token") {
			return true
		}
		http.Error(w, "Forbidden", http.StatusForbidden)
		return false
	}
	cookie, err := r.Cookie("csrf_token")
	if err != nil || cookie.Value == "" {
		http.Error(w, "CSRF tokenが必要です", http.StatusForbidden)
		return false
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "フォームパース失敗", http.StatusBadRequest)
		return false
	}
	token := r.FormValue("csrf_token")
	if token == "" || subtle.ConstantTimeCompare([]byte(cookie.Value), []byte(token)) != 1 {
		http.Error(w, "CSRF tokenが不正です", http.StatusForbidden)
		return false
	}
	return true
}

func (s *Server) Start(ctx context.Context) error {
	s.appCtx = ctx

	s.server = &http.Server{
		Addr:    s.address,
		Handler: s.Handler(),
	}

	slog.Info("WebUIサーバー開始", "port", s.port)

	return serveHTTP(ctx, s.server, s.server.ListenAndServe)
}
