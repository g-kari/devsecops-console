package main

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/config"
	"github.com/g-kari/dependabot-alert-notice/internal/policy"
	"github.com/g-kari/dependabot-alert-notice/internal/queue"
	"github.com/g-kari/dependabot-alert-notice/internal/store"
	"github.com/g-kari/dependabot-alert-notice/internal/web"
)

func TestPollRuntimeReschedulesOnlyOnCommittedIntervalChange(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		var interval atomic.Int64
		interval.Store(int64(time.Hour))
		var unavailable atomic.Bool
		guard := policy.NewGuard(func() (config.Snapshot, error) {
			if unavailable.Load() {
				return config.Snapshot{}, errors.New("synthetic unavailable")
			}
			return config.Snapshot{Config: config.Config{PollInterval: time.Duration(interval.Load()), Targets: []config.Target{{Owner: "fixture", Repo: "app"}}}}, nil
		})
		q := queue.New(20, 0)
		q.Start(ctx)
		defer func() { cancel(); q.Stop() }()
		changed := make(chan struct{}, 1)
		notify := func() {
			select {
			case changed <- struct{}{}:
			default:
			}
		}
		done := make(chan struct{})
		go func() { defer close(done); pollLoopWithChanges(ctx, nil, q, changed, guard) }()
		synctest.Wait()
		check := func(n int) {
			t.Helper()
			synctest.Wait()
			if q.Len() != n {
				t.Fatalf("queued=%d want=%d", q.Len(), n)
			}
		}
		check(0)
		time.Sleep(10 * time.Minute)
		// Save a shorter interval. The first automatic collection must not wait for the old hour.
		interval.Store(int64(5 * time.Minute))
		notify()
		synctest.Wait()
		time.Sleep(4 * time.Minute)
		check(0)
		// Unrelated setting notification with same interval must not postpone collection.
		notify()
		synctest.Wait()
		time.Sleep(time.Minute)
		check(1)
		time.Sleep(5 * time.Minute)
		check(2)
		// Rejected save changes neither stored value nor notification.
		time.Sleep(5 * time.Minute)
		check(3)
		// Several saves coalesce to the most recent interval.
		interval.Store(int64(2 * time.Minute))
		interval.Store(int64(30 * time.Minute))
		notify()
		synctest.Wait()
		time.Sleep(5 * time.Minute)
		check(3)
		time.Sleep(25 * time.Minute)
		check(4)
		// If saved configuration is unavailable, never enqueue from a stale snapshot.
		unavailable.Store(true)
		time.Sleep(30 * time.Minute)
		check(4)
		unavailable.Store(false)
		notify()
		synctest.Wait()
		time.Sleep(30 * time.Minute)
		check(5)
		cancel()
		synctest.Wait()
		<-done
		time.Sleep(time.Hour)
		check(5)
	})
}

// Exercise the same handler, callback registration, guard and queue as startup.
// No queue workers or external clients are started in this synthetic fixture.
func TestPollRuntimeWebSaveChangesNextCollection(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	synctest.Test(t, func(t *testing.T) {
		cfg := config.Defaults()
		cfg.PollInterval = time.Hour
		cfg.ConfigRevision = 7
		cfg.Targets = []config.Target{{Owner: "fixture", Repo: "app"}}
		if err := config.Save(path, cfg); err != nil {
			t.Fatal(err)
		}
		s := store.New()
		defer func() {
			if err := s.Close(); err != nil {
				t.Errorf("close fixture store: %v", err)
			}
		}()
		srv := web.New(cfg, path, s, nil)
		var evaluatorChanges int
		notifications, changed := bindSettingsChangeSignals(srv, func(config.Config) { evaluatorChanges++ })
		ctx, cancel := context.WithCancel(context.Background())
		q := queue.New(10, 0)
		q.Start(ctx)
		defer func() { cancel(); q.Stop() }()
		done := make(chan struct{})
		go func() { defer close(done); pollLoopWithChanges(ctx, cfg, q, changed, srv.RepositoryPolicy()) }()
		synctest.Wait()
		post := func(revision, interval string, want int) {
			t.Helper()
			form := url.Values{"revision": {revision}, "poll_interval": {interval}}
			req := httptest.NewRequest(http.MethodPost, "/settings", strings.NewReader(form.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			res := httptest.NewRecorder()
			srv.Handler().ServeHTTP(res, req)
			if res.Code != want {
				t.Fatalf("status %d want %d: %s", res.Code, want, res.Body.String())
			}
			synctest.Wait()
		}
		check := func(n int) {
			t.Helper()
			synctest.Wait()
			if q.Len() != n {
				t.Fatalf("queued %d want %d", q.Len(), n)
			}
		}
		time.Sleep(10 * time.Minute)
		check(0)
		post("7", "5m", http.StatusSeeOther)
		select {
		case <-notifications:
		default:
			t.Fatal("notification callback missing")
		}
		time.Sleep(4 * time.Minute)
		check(0)
		post("7", "1m", http.StatusConflict)
		post("8", "0s", http.StatusBadRequest)
		if evaluatorChanges != 1 {
			t.Fatalf("rejected save called evaluator: %d", evaluatorChanges)
		}
		select {
		case <-notifications:
			t.Fatal("rejected save notified")
		default:
		}
		snapshot, err := srv.ConfigurationSnapshot()
		if err != nil || snapshot.Config.PollInterval != 5*time.Minute || snapshot.Revision != 8 {
			t.Fatalf("snapshot failed or changed: revision=%d err=%v", snapshot.Revision, err)
		}
		time.Sleep(time.Minute)
		check(1)
		post("8", "30m", http.StatusSeeOther)
		time.Sleep(5 * time.Minute)
		check(1)
		time.Sleep(25 * time.Minute)
		check(2)
		cancel()
		synctest.Wait()
		<-done
		time.Sleep(time.Hour)
		check(2)
	})
}
