package web

import (
	"context"
	"errors"
	"fmt"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/config"
	"github.com/g-kari/dependabot-alert-notice/internal/feed"
	"github.com/g-kari/dependabot-alert-notice/internal/model"
	"github.com/g-kari/dependabot-alert-notice/internal/store"
)

func TestReportRefreshLocation(t *testing.T) {
	values := url.Values{"days": {"30"}, "feed": {"配信+元&#"}, "repo": {"org/repo"}, "cve": {"CVE-2026-12345"}}
	want := "/reports/vulnerabilities?" + values.Encode()
	values.Set("page", "3")
	values.Set("csrf_token", "fixture")
	r := httptest.NewRequest(http.MethodPost, "/reports/vulnerabilities/refresh", strings.NewReader(values.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if got := reportRefreshLocation(r); got != want {
		t.Errorf("location = %q, want %q", got, want)
	}
	if got := reportRefreshLocation(httptest.NewRequest(http.MethodPost, "/reports/vulnerabilities/refresh?repo=ignored", nil)); got != "/reports/vulnerabilities" {
		t.Errorf("empty form location = %q", got)
	}
}

func TestVulnerabilityReportArticleLinks(t *testing.T) {
	srv, s, _ := newTestServer(t)
	t.Cleanup(func() { _ = s.Close() })
	srv.feedRefreshing = true
	now := time.Now().UTC()
	const title = "Atlas Server 4.2 セキュリティ更新"
	const vendor = "https://vendor.example/rss"
	const news = "https://news.example/rss"
	articles := []struct{ source, title, link, labelSuffix string }{
		{vendor, "Atlas CLI & SDK 更新", "https://vendor.example/cli?a=1&b=2", "Atlas CLI & SDK 更新"},
		{vendor, title, "https://vendor.example/server", title + "、配信元 " + vendor + "、1件目"},
		{news, title, "https://news.example/atlas", title + "、配信元 " + news},
		{vendor, title, "https://vendor.example/server-update", title + "、配信元 " + vendor + "、2件目"},
		{news, "", "https://news.example/bulletin", "配信元 " + news + "、1件目"},
		{news, "", "https://news.example/follow-up", "配信元 " + news + "、2件目"},
		{vendor, "", "https://vendor.example/notice", "配信元 " + vendor},
		{vendor, "", "/missing-host", ""},
	}
	for i, a := range articles {
		rss := fmt.Sprintf(`<rss><channel><item><title>%s</title><link>%s</link><pubDate>%s</pubDate></item></channel></rss>`,
			html.EscapeString(a.title), html.EscapeString(a.link), now.Add(-time.Duration(i)*time.Minute).Format(time.RFC3339))
		items, err := feed.Parse([]byte(rss), 1)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.SaveFeedItems(context.Background(), a.source, items, now); err != nil {
			t.Fatal(err)
		}
	}
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/reports/vulnerabilities", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("status %d", w.Code)
	}
	body := html.UnescapeString(w.Body.String())
	for _, a := range articles {
		if a.labelSuffix == "" {
			if strings.Contains(body, `href="`+a.link+`"`) {
				t.Errorf("unexpected article link %s", a.link)
			}
			continue
		}
		want := fmt.Sprintf(`href="%s" target="_blank" rel="noopener noreferrer" aria-label="配信元の記事を開く ↗、%s">配信元の記事を開く ↗</a>`, a.link, a.labelSuffix)
		if !strings.Contains(body, want) {
			t.Errorf("missing article link %s", want)
		}
	}
}

func TestVulnerabilityReportAlertLinkNames(t *testing.T) {
	srv, s, _ := newTestServer(t)
	t.Cleanup(func() { _ = s.Close() })
	now := time.Now().UTC()
	items, err := feed.Parse([]byte(`<rss><channel><item><title>Update CVE-2026-12345</title><link>https://vendor.invalid/news</link></item></channel></rss>`), 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SaveFeedItems(t.Context(), "https://vendor.invalid/rss", items, now); err != nil {
		t.Fatal(err)
	}
	alerts := []model.Alert{
		{Owner: "testorg", Repo: "shared", Number: 77},
		{Owner: "org", Repo: "shared", Number: 77},
		{Owner: "org", Repo: "shared", Number: 78},
	}
	var links []string
	for _, alert := range alerts {
		alert.CVEID = "CVE-2026-12345"
		rec := &model.AlertRecord{Alert: alert, NotifiedAt: now}
		if !s.Save(rec) {
			t.Fatalf("save %s/%s #%d", alert.Owner, alert.Repo, alert.Number)
		}
		links = append(links, fmt.Sprintf(`href="/alerts/%d" aria-label="アラートを開く、%s/%s #%d">アラートを開く</a>`, rec.Alert.ID, alert.Owner, alert.Repo, alert.Number))
	}
	for _, phase := range []string{"before", "excluded", "resumed"} {
		srv.cfg.Targets[0].Excludes = nil
		if phase == "excluded" {
			srv.cfg.Targets[0].Excludes = []string{"shared"}
		}
		w := httptest.NewRecorder()
		srv.Handler().ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/reports/vulnerabilities?cve=CVE-2026-12345", nil))
		if w.Code != http.StatusOK {
			t.Fatalf("%s: status %d", phase, w.Code)
		}

		for i, link := range links {
			want := 1
			if phase == "excluded" && alerts[i].Owner == "testorg" {
				want = 0
			}
			if got := strings.Count(w.Body.String(), link); got != want {
				t.Errorf("%s: %s count = %d, want %d", phase, link, got, want)
			}
		}
	}
}

func TestVulnerabilityReportPaginationAndFilters(t *testing.T) {
	srv, s, _ := newTestServer(t)
	t.Cleanup(func() { _ = s.Close() })
	now := time.Now().UTC()
	items := make([]feed.Item, 53)
	for i := range items {
		items[i] = feed.Item{ExternalID: fmt.Sprint(i), Title: fmt.Sprintf("advisory-%02d", i), Published: now.Add(-time.Duration(i) * time.Minute), CVEIDs: []string{"CVE-2026-12345"}}
	}
	if err := s.SaveFeedItems(context.Background(), "https://example.com/feed", items, now); err != nil {
		t.Fatal(err)
	}
	request := func(path string) string {
		t.Helper()
		w := httptest.NewRecorder()
		srv.Handler().ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
		if w.Code != http.StatusOK {
			t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
		}
		return w.Body.String()
	}
	body := request("/reports/vulnerabilities?days=30&feed=example.com&cve=CVE-2026-12345")
	if !strings.Contains(body, `<form id="report-filters" method="GET" action="/reports/vulnerabilities#report-results"`) {
		t.Error("search should navigate to the results summary like pagination")
	}
	const firstPage = `<input type="hidden" name="page" value="1">`
	for _, suffix := range []string{"", "&page=1", "&page=2"} {
		result := request("/reports/vulnerabilities?days=30&feed=example.com&cve=CVE-2026-12345&repo=" + suffix)
		_, form, _ := strings.Cut(result, `id="report-filters"`)
		form, _, _ = strings.Cut(form, "</form>")
		if strings.Contains(form, firstPage) != (suffix == "") {
			t.Errorf("search must change the query even with unchanged filters, current page suffix %q", suffix)
		}
	}
	for _, want := range []string{
		`id="report-days-help" class="text-muted"><noscript>期間は1〜90の整数`,
		`「10.0」や「1e1」は7日間で検索されるため、10日間なら「10」と入力してください。</noscript>`,
		`<strong id="report-days-error" hidden></strong>`,
		`id="report-days" name="days" type="number" min="1" max="90" value="30" required aria-describedby="report-days-help report-days-error"`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("missing report period control or guidance: %s", want)
		}
	}
	if !strings.Contains(body, "次のページ") || !strings.Contains(body, "53 件") || strings.Contains(body, "advisory-25") {
		t.Fatal("first page should show 25 articles, total count and next page")
	}
	if !strings.Contains(body, "cve=CVE-2026-12345") || !strings.Contains(body, "days=30") || !strings.Contains(body, "feed=example.com") {
		t.Fatal("pagination link lost filters")
	}
	body = request("/reports/vulnerabilities?days=30&feed=example.com&cve=CVE-2026-12345&page=2")
	if !strings.Contains(body, "advisory-25") || strings.Contains(body, "advisory-50") {
		t.Fatal("middle page should show the second batch of articles")
	}
	summary := strings.Index(body, `<p id="report-results" class="text-muted">対象期間 30 日・53 件`)
	if summary < strings.Index(body, `id="report-filters"`) || summary >= strings.Index(body, "<article") || strings.Count(body, `id="report-results"`) != 1 {
		t.Error("pagination should target the unique result summary between filters and articles")
	}
	const base = `href="/reports/vulnerabilities?cve=CVE-2026-12345&days=30&feed=example.com&page=`
	for _, link := range []string{
		base + `1#report-results" rel="prev" aria-label="前のページ、1ページ目">← 前のページ</a>`,
		base + `3#report-results" rel="next" aria-label="次のページ、3ページ目">次のページ →</a>`,
	} {
		if !strings.Contains(html.UnescapeString(body), link) {
			t.Errorf("page 2 missing %s", link)
		}
	}
	body = request("/reports/vulnerabilities?days=30&feed=example.com&cve=CVE-2026-12345&page=3")
	if !strings.Contains(body, "advisory-50") || strings.Contains(body, "次のページ") || !strings.Contains(body, "前のページ") {
		t.Fatal("last page should show remaining articles and only previous link")
	}
	if !strings.Contains(body, `aria-label="前のページ、2ページ目"`) {
		t.Error("page 3 should link back to page 2 by name")
	}
	request("/reports/vulnerabilities?page=9223372036854775807")
	body = request("/reports/vulnerabilities?days=30&feed=example.com&cve=CVE-2026-12345&repo=org%2Frepo")
	for name, value := range map[string]string{"days": "30", "feed": "example.com", "cve": "CVE-2026-12345", "repo": "org/repo"} {
		if !strings.Contains(body, fmt.Sprintf(`type="hidden" name="%s" value="%s"`, name, value)) {
			t.Errorf("refresh form lost %s", name)
		}
	}
}

func TestVulnerabilityReportEmptyPageRecovery(t *testing.T) {
	srv, s, _ := newTestServer(t)
	t.Cleanup(func() { _ = s.Close() })
	srv.cfg.Targets = []config.Target{{Owner: "org", Excludes: []string{"excluded"}}}
	now := time.Now().UTC()
	const cve = "CVE-2026-12345"
	s.Save(&model.AlertRecord{Alert: model.Alert{Owner: "org", Repo: "active", Number: 1, CVEID: cve}, NotifiedAt: now})
	item := feed.Item{ExternalID: "one", Title: "matching-article", CVEIDs: []string{cve}, Published: now}
	if err := s.SaveFeedItems(context.Background(), "https://example.com/feed", []feed.Item{item}, now); err != nil {
		t.Fatal(err)
	}
	get := func(path string) string {
		t.Helper()
		w := httptest.NewRecorder()
		srv.Handler().ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
		if w.Code != http.StatusOK {
			t.Fatalf("status %d", w.Code)
		}
		return html.UnescapeString(w.Body.String())
	}
	const base = "/reports/vulnerabilities?cve=" + cve + "&days=30&feed=example.com&page="
	const repo = "&repo=org%2Factive"
	body := get(base + "1000000" + repo)
	first := base + "1" + repo
	if !strings.Contains(body, `href="`+first+`#report-results">検索条件を保って先頭ページへ戻る</a>`) || strings.Contains(body, "前のページ") {
		t.Error("expected recovery at the results with all four filters")
	}
	if !strings.Contains(get(first), "matching-article") {
		t.Error("first page did not restore article")
	}
	for _, path := range []string{base + "9&repo=org%2Fexcluded", "/reports/vulnerabilities?page=9&feed=missing"} {
		if strings.Contains(get(path), "記事のページ送り") {
			t.Error("unexpected pagination for " + path)
		}
	}
}

func TestVulnerabilityReportShowsPartialFailureAndRefreshing(t *testing.T) {
	srv, s, _ := newTestServer(t)
	t.Cleanup(func() { _ = s.Close() })
	srv.cfg.RSS = config.RSSConfig{Enabled: true, Feeds: []config.RSSFeed{{Name: "Working Feed", URL: "https://working.example", Enabled: true}, {Name: "Blocked Feed", URL: "https://blocked.example", Enabled: true}}}
	now := time.Now().UTC()
	if err := s.SaveFeedStatus(context.Background(), store.FeedStatus{FeedURL: "https://working.example", LastAttemptAt: &now, LastSuccessAt: &now, ItemCount: 3}); err != nil {
		t.Fatal(err)
	}
	if err := s.RecordFeedFailure(context.Background(), store.FeedStatus{FeedURL: "https://blocked.example", LastAttemptAt: &now, LastError: "403 Forbidden"}); err != nil {
		t.Fatal(err)
	}
	srv.feedRefreshing = true
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/reports/vulnerabilities", nil))
	for _, want := range []string{"<h1>脆弱性レポート</h1>", "Working Feed", "Blocked Feed", "403 Forbidden", "更新中", "disabled", "一部のフィード"} {
		if !strings.Contains(w.Body.String(), want) {
			t.Errorf("report missing %q", want)
		}
	}
}

func TestVulnerabilityReportExcludesOnlyRepositoryAssociation(t *testing.T) {
	srv, s, _ := newTestServer(t)
	t.Cleanup(func() { _ = s.Close() })
	srv.cfg.Targets = []config.Target{{Owner: "ORG", Excludes: []string{"excluded"}}}
	now := time.Now().UTC()
	for i, repo := range []string{"excluded", "active"} {
		s.Save(&model.AlertRecord{Alert: model.Alert{Owner: "org", Repo: repo, Number: i + 1, CVEID: "CVE-2026-12345"}, NotifiedAt: now})
	}
	if err := s.SaveFeedItems(context.Background(), "https://example.com/feed", []feed.Item{{ExternalID: "one", Title: "kept-article", CVEIDs: []string{"CVE-2026-12345"}}}, now); err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/reports/vulnerabilities", nil))
	body := w.Body.String()
	if !strings.Contains(body, "kept-article") || !strings.Contains(body, "org/active") || strings.Contains(body, "org/excluded") {
		t.Fatal("exclusion should hide association and keep article")
	}
	if !strings.Contains(body, "暫定（要確認）") || !strings.Contains(body, "不明") || !strings.Contains(body, "確認する項目") {
		t.Fatal("unconfirmed score and unknown CVSS must be explained")
	}
}

func TestRefreshFeedsPartialFailurePreservesPreviousResult(t *testing.T) {
	srv, s, _ := newTestServer(t)
	t.Cleanup(func() { _ = s.Close() })
	ctx := context.Background()
	now := time.Now().UTC().Add(-time.Hour)
	blocked := "https://blocked.example/feed"
	working := "https://working.example/feed"
	srv.cfg.RSS = config.RSSConfig{Enabled: true, Feeds: []config.RSSFeed{{URL: blocked, Name: "blocked", Enabled: true}, {URL: working, Name: "working", Enabled: true}}}
	if err := s.CommitFeed(ctx, store.FeedBatch{FeedURL: blocked, Items: []feed.Item{{ExternalID: "previous", Title: "previous"}}, FetchedAt: now}); err != nil {
		t.Fatal(err)
	}
	srv.fetchFeed = func(_ context.Context, url string, _ feed.FetchOptions) (feed.FetchResult, error) {
		if url == blocked {
			return feed.FetchResult{}, errors.New("403 Forbidden")
		}
		return feed.FetchResult{Items: []feed.Item{{ExternalID: "new", Title: "new"}}}, nil
	}
	if err := srv.RefreshFeeds(ctx); err == nil || !strings.Contains(err.Error(), "blocked") {
		t.Fatalf("partial failure missing: %v", err)
	}
	items, err := s.ListFeedItems(ctx, 10)
	if err != nil || len(items) != 2 {
		t.Fatalf("partial results lost: items=%+v err=%v", items, err)
	}
	statuses, err := s.ListFeedStatuses(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, status := range statuses {
		if status.FeedURL == blocked && (status.LastSuccessAt == nil || !status.LastSuccessAt.Equal(now) || status.LastError != "403 Forbidden" || status.ItemCount != 1) {
			t.Fatalf("failed feed lost previous success: %+v", status)
		}
	}
}

func TestRefreshFeedsConditionalRequestAndPersistedRetry(t *testing.T) {
	srv, s, _ := newTestServer(t)
	t.Cleanup(func() { _ = s.Close() })
	ctx := context.Background()
	url := "https://example.com/feed"
	srv.cfg.RSS = config.RSSConfig{Enabled: true, Feeds: []config.RSSFeed{{URL: url, Name: "fixture", Enabled: true}}}
	before := time.Now().UTC().Add(-time.Hour)
	if err := s.CommitFeed(ctx, store.FeedBatch{FeedURL: url, Items: []feed.Item{{ExternalID: "previous", Title: "previous"}}, FetchedAt: before, ETag: "version-one"}); err != nil {
		t.Fatal(err)
	}
	srv.fetchFeed = func(_ context.Context, _ string, options feed.FetchOptions) (feed.FetchResult, error) {
		if options.ETag != "version-one" {
			t.Errorf("persisted ETag not sent: %+v", options)
		}
		return feed.FetchResult{NotModified: true, ETag: options.ETag}, nil
	}
	if err := srv.RefreshFeeds(ctx); err != nil {
		t.Fatal(err)
	}
	statuses, err := s.ListFeedStatuses(ctx)
	if err != nil || len(statuses) != 1 || statuses[0].LastSuccessAt == nil || !statuses[0].LastSuccessAt.After(before) || statuses[0].ItemCount != 1 || statuses[0].ETag != "version-one" {
		t.Fatalf("304 should preserve articles/count/validator: %+v %v", statuses, err)
	}
	due := time.Now().UTC().Add(time.Minute)
	srv.fetchFeed = func(context.Context, string, feed.FetchOptions) (feed.FetchResult, error) {
		return feed.FetchResult{}, &feed.HTTPStatusError{StatusCode: 429, Status: "429 Too Many Requests", RetryAt: due}
	}
	if err := srv.RefreshFeeds(ctx); err == nil {
		t.Fatal("429 should report a source failure")
	}
	// A new server must honor the persisted waiting time, including manual refresh.
	restarted := New(srv.cfg, "", s, nil)
	calls := 0
	restarted.fetchFeed = func(context.Context, string, feed.FetchOptions) (feed.FetchResult, error) {
		calls++
		return feed.FetchResult{}, nil
	}
	if err := restarted.RefreshFeeds(ctx); err != nil || calls != 0 {
		t.Fatalf("rate-limited source retried early: calls=%d err=%v", calls, err)
	}
	items, err := s.ListFeedItems(ctx, 10)
	if err != nil || len(items) != 1 || items[0].ExternalID != "previous" {
		t.Fatalf("304/429 changed articles: %+v %v", items, err)
	}
	statuses, err = s.ListFeedStatuses(ctx)
	if err != nil || len(statuses) != 1 || statuses[0].NextAttemptAt == nil || !statuses[0].NextAttemptAt.Equal(due) {
		t.Fatalf("retry deadline not persisted: %+v %v", statuses, err)
	}
	past := time.Now().UTC().Add(-time.Minute)
	status := statuses[0]
	status.NextAttemptAt = &past
	if err := s.SaveFeedStatus(ctx, status); err != nil {
		t.Fatal(err)
	}
	restarted.fetchFeed = func(context.Context, string, feed.FetchOptions) (feed.FetchResult, error) {
		calls++
		return feed.FetchResult{Items: []feed.Item{{ExternalID: "after-retry", Title: "after retry"}}, ETag: "version-two"}, nil
	}
	if err := restarted.RefreshFeeds(ctx); err != nil || calls != 1 {
		t.Fatalf("expired retry should resume: calls=%d err=%v", calls, err)
	}
	statuses, err = s.ListFeedStatuses(ctx)
	if err != nil || statuses[0].NextAttemptAt != nil || statuses[0].LastError != "" || statuses[0].ETag != "version-two" {
		t.Fatalf("success should clear retry/error and update validator: %+v %v", statuses, err)
	}
}
