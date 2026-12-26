package main

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/config"
	"github.com/g-kari/dependabot-alert-notice/internal/model"
	"github.com/g-kari/dependabot-alert-notice/internal/queue"
	"github.com/g-kari/dependabot-alert-notice/internal/store"
	"github.com/g-kari/dependabot-alert-notice/internal/web"
	"gopkg.in/yaml.v3"
)

// This test joins two existing candidates. All HTTP requests are in-process,
// the repository is synthetic, and the queue has zero workers or clients.
func TestPollCoverageSettingsAndHistoricalReceiptIntegration(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	synctest.Test(t, func(t *testing.T) {
		cfg := config.Defaults()
		cfg.PollInterval = time.Hour
		cfg.ConfigRevision = 7
		cfg.Targets = []config.Target{{Owner: "fixture", Repo: "app"}}
		if err := config.Save(path, cfg); err != nil {
			t.Fatal(err)
		}
		db := store.New()
		defer func() {
			if err := db.Close(); err != nil {
				t.Error(err)
			}
		}()
		srv := web.New(cfg, path, db, nil)
		handler := srv.Handler()
		changes := 0
		notifications, changed := bindSettingsChangeSignals(srv, func(config.Config) { changes++ })
		ctx, cancel := context.WithCancel(t.Context())
		q := queue.New(10, 0)
		q.Start(ctx)
		defer func() { cancel(); q.Stop() }()
		done := make(chan struct{})
		go func() {
			defer close(done)
			pollLoopWithChanges(ctx, cfg, q, changed, srv.RepositoryPolicy())
		}()
		synctest.Wait()

		request := func(method, target string, form url.Values, status int) string {
			t.Helper()
			req := httptest.NewRequest(method, target, strings.NewReader(form.Encode()))
			if method == http.MethodPost {
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			}
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			if rec.Code != status {
				t.Fatalf("%s %s: %d want %d", method, target, rec.Code, status)
			}
			synctest.Wait()
			return rec.Body.String()
		}
		settings := func(value, rev string) {
			t.Helper()
			body := request(http.MethodGet, "/settings", nil, http.StatusOK)
			for _, want := range []string{
				`name="poll_interval" value="` + value + `"`,
				`name="revision" value="` + rev + `"`,
			} {
				if !strings.Contains(body, want) {
					t.Errorf("settings did not render %q", want)
				}
			}
		}
		save := func(revision, interval string, status int) {
			t.Helper()
			request(http.MethodPost, "/settings", url.Values{"revision": {revision}, "poll_interval": {interval}}, status)
		}
		readFile := func() []byte {
			t.Helper()
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			return data
		}
		snapshot := func(interval time.Duration, rev uint64) {
			t.Helper()
			current, err := srv.ConfigurationSnapshot()
			if err != nil || current.Config.PollInterval != interval || current.Revision != rev {
				t.Fatal("unexpected live configuration snapshot")
			}
			var saved config.Config
			if err := yaml.Unmarshal(readFile(), &saved); err != nil || saved.PollInterval != interval || saved.ConfigRevision != rev ||
				!reflect.DeepEqual(saved.Targets, []config.Target{{Owner: "fixture", Repo: "app"}}) {
				t.Fatal("unexpected persisted configuration snapshot")
			}
		}
		history := func() []model.IngestRun {
			t.Helper()
			runs, err := db.QueryIngestRuns(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			return runs
		}
		record := func(at time.Time) string {
			t.Helper()
			run, err := db.StartIngestRun(t.Context(), "dependabot", "fixture/app", at)
			if err != nil {
				t.Fatal(err)
			}
			if err := db.FinishIngestRun(t.Context(), run.ID, "success", "full", "", at); err != nil {
				t.Fatal(err)
			}
			return run.ID
		}
		coverage := func(at time.Time, reviewed bool, rev, displayedStamp string) {
			t.Helper()
			params := url.Values{"as_of": {at.UTC().Format(time.RFC3339Nano)}}
			path := "/integrations/coverage?"
			all := request(http.MethodGet, path+params.Encode(), nil, http.StatusOK)
			params.Set("review", "1")
			review := request(http.MethodGet, path+params.Encode(), nil, http.StatusOK)
			wantCount := "要確認 0 件"
			if reviewed {
				wantCount = "要確認 1 件"
			}
			for _, body := range []string{all, review} {
				for _, want := range []string{wantCount, "設定の版 " + rev, "現在の設定での検査完了や正常な検出ゼロ件を証明しません"} {
					if !strings.Contains(body, want) {
						t.Errorf("coverage missing %q", want)
					}
				}
			}
			_, tail, found := strings.Cut(all, "<h3>fixture/app</h3>")
			row, _, closed := strings.Cut(tail, "</li>")
			if !found || !closed || !strings.Contains(row, "全範囲の成功記録") || !strings.Contains(row, displayedStamp) ||
				strings.Contains(row, "古い記録") != reviewed {
				t.Fatal("historical successful row, timestamp or freshness incorrect")
			}
			if strings.Contains(review, "<h3>fixture/app</h3>") != reviewed {
				t.Fatal("review filter membership incorrect")
			}
		}
		queued := func(want int) {
			t.Helper()
			synctest.Wait()
			if q.Len() != want {
				t.Fatalf("queued %d want %d", q.Len(), want)
			}
		}

		observed := time.Date(2026, 12, 26, 9, 0, 0, 0, time.UTC)
		pinned := observed.Add(30 * time.Minute)
		firstID := record(observed)
		before := history()
		if len(before) != 1 || before[0].ID != firstID || before[0].FinishedAt == nil || !before[0].FinishedAt.Equal(observed) {
			t.Fatal("unexpected synthetic original receipt")
		}
		const firstStamp = "2026-12-26T09:00:00Z"
		settings("1h0m0s", "7")
		snapshot(time.Hour, 7)
		coverage(pinned, false, "7", firstStamp)
		coverage(observed.Add(time.Hour), false, "7", firstStamp)
		coverage(observed.Add(time.Hour).Add(time.Nanosecond), true, "7", firstStamp)
		queued(0)

		time.Sleep(10 * time.Minute)
		save("7", "15m", http.StatusSeeOther)
		settings("15m0s", "8")
		snapshot(15*time.Minute, 8)
		coverage(pinned, true, "8", firstStamp)
		coverage(observed.Add(15*time.Minute), false, "8", firstStamp)
		coverage(observed.Add(15*time.Minute).Add(time.Nanosecond), true, "8", firstStamp)
		if changes != 1 || !reflect.DeepEqual(before, history()) {
			t.Fatal("valid save lost receipt or changed callback count")
		}
		select {
		case <-notifications:
		default:
			t.Fatal("committed settings notification absent")
		}
		committed := readFile()
		time.Sleep(14 * time.Minute)
		queued(0)
		save("7", "1m", http.StatusConflict)
		save("8", "0s", http.StatusBadRequest)
		snapshot(15*time.Minute, 8)
		coverage(pinned, true, "8", firstStamp)
		if changes != 1 || !bytes.Equal(committed, readFile()) || !reflect.DeepEqual(before, history()) {
			t.Fatal("rejected save mutated source, config or notifications")
		}
		select {
		case <-notifications:
			t.Fatal("rejected save notified runtime")
		default:
		}
		queued(0)
		time.Sleep(time.Minute)
		queued(1)
		coverage(pinned, true, "8", firstStamp)
		if !reflect.DeepEqual(before, history()) {
			t.Fatal("enqueue fabricated collection completion")
		}
		// A later explicitly completed synthetic receipt is separate from
		// the queued work; no worker is launched and no scan is performed.
		newTime := pinned.Add(16 * time.Minute)
		secondID := record(newTime)
		after := history()
		if len(after) != 2 || secondID == firstID {
			t.Fatal("second receipt not retained separately")
		}
		kept := false
		for _, receipt := range after {
			if reflect.DeepEqual(receipt, before[0]) {
				kept = true
			}
		}
		if !kept {
			t.Fatal("prior receipt changed")
		}
		coverage(newTime.Add(time.Minute), false, "8", "2026-12-26T09:46:00Z")
		queued(1)
		cancel()
		synctest.Wait()
		<-done
		time.Sleep(time.Hour)
		queued(1)
	})
}
