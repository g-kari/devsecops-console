package web

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/g-kari/dependabot-alert-notice/internal/queue"
)

func repoPollPoster(t *testing.T, q *queue.Queue) func(string, string, int) {
	t.Helper()
	srv, db, _ := newTestServer(t)
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Errorf("close test store: %v", err)
		}
	})

	srv.SetQueue(q)
	return func(owner, repo string, want int) {
		t.Helper()
		form := url.Values{"owner": {owner}, "repo": {repo}}
		req := httptest.NewRequest(http.MethodPost, "/api/poll/repo", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		srv.handlePollRepo(w, req)
		if w.Code != want || (want == http.StatusSeeOther && w.Header().Get("Location") != "/?view=repo") {
			t.Errorf("%s/%s: status %d, location %q, want %d", owner, repo, w.Code, w.Header().Get("Location"), want)
		}
	}
}

func TestPollRepoRejectsCanceledQueueWithPendingJob(t *testing.T) {
	q := queue.New(2, 0)
	post := repoPollPoster(t, q)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	q.Start(ctx)
	defer q.Stop()
	post("org", "shared", http.StatusSeeOther)
	cancel()
	post("org", "shared", http.StatusServiceUnavailable)
	post("testorg", "shared", http.StatusServiceUnavailable)
	if q.Len() != 1 {
		t.Fatalf("after cancellation: queued %d, want 1", q.Len())
	}
}

func TestPollRepoRejectsDuplicateWhileStopping(t *testing.T) {
	q := queue.New(2, 1)
	post := repoPollPoster(t, q)
	started, stopping, release := make(chan struct{}), make(chan struct{}), make(chan struct{})
	q.Register(queue.JobFetchAlerts, func(ctx context.Context, _ queue.Job) error {
		close(started)
		<-ctx.Done()
		close(stopping)
		<-release
		return nil
	})
	q.Start(t.Context())
	post("org", "shared", http.StatusSeeOther)
	if t.Failed() {
		close(release)
		q.Stop()
		return
	}
	<-started
	done := make(chan struct{})
	go func() { q.Stop(); close(done) }()
	<-stopping
	post("org", "shared", http.StatusServiceUnavailable)
	close(release)
	<-done
}

func TestPollRepoCoalescesOnlyOutstandingRequests(t *testing.T) {
	q := queue.New(2, 1)
	defer q.Stop()
	post := repoPollPoster(t, q)
	burst := func() {
		gate := make(chan struct{})
		var wg sync.WaitGroup
		for range 8 {
			wg.Go(func() {
				<-gate
				post("org", "shared", http.StatusSeeOther)
			})
		}
		close(gate)
		wg.Wait()
	}
	burst()
	post("org", "SHARED", http.StatusSeeOther)
	if q.Len() != 1 {
		t.Fatalf("duplicate: queued %d, want 1", q.Len())
	}
	post("testorg", "shared", http.StatusSeeOther)
	post("org", "other", http.StatusServiceUnavailable)

	started := make(chan struct{})
	release := make(chan struct{})
	calls := 0
	q.Register(queue.JobFetchAlerts, func(ctx context.Context, _ queue.Job) error {
		calls++
		if calls == 1 {
			close(started)
			select {
			case <-release:
			case <-ctx.Done():
				return ctx.Err()
			}
			return errors.New("synthetic failure")
		}
		return nil
	})
	q.Start(t.Context())
	<-started
	burst()
	close(release)
	q.Wait()
	if calls != 2 {
		t.Fatalf("after concurrent submission: executed %d, want 2", calls)
	}
	post("org", "shared", http.StatusSeeOther)
	post("org", "other", http.StatusSeeOther)
	q.Wait()
	post("org", "shared", http.StatusSeeOther)
	q.Wait()
	if calls != 5 {
		t.Fatalf("after retries: executed %d, want 5", calls)
	}
}
