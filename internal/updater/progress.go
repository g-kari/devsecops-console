package updater

import (
	"context"
	"errors"
	"net/url"
	"strings"
	"sync"
	"time"
)

// Status is a point-in-time view of this process's scheduled updates.
type Status struct {
	Current, Latest, Phase, Advice, Notes, ReleaseURL string
	Started, Finished, Next, ReleaseConfirmedAt       time.Time
	Busy, Failed, ReleaseConfirmedThisAttempt         bool
}

// Monitor observes one serial release scheduler. Raw errors never enter its snapshot.
type Monitor struct {
	mu       sync.RWMutex
	status   Status
	interval time.Duration
	repo     string
	now      func() time.Time
}

// NewMonitor describes the initial wait without requesting a release.
func NewMonitor(current, repo string, interval time.Duration) *Monitor {
	m := &Monitor{repo: repo, interval: interval, now: time.Now}
	m.status = Status{Current: current, Phase: "初回確認待ち", Next: m.now().Add(interval), ReleaseURL: m.link(current)}
	return m
}

func (m *Monitor) link(tag string) string {
	if _, err := parseVersion(tag); err != nil || !repositoryPattern.MatchString(m.repo) {
		return ""
	}
	return "https://github.com/" + m.repo + "/releases/tag/" + url.PathEscape(tag)
}

// Snapshot returns a copy without waiting for any release requests.
func (m *Monitor) Snapshot() Status {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.status
}

// Disable records a fixed explanation when no scheduler is started.
func (m *Monitor) Disable(reason string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.status.Phase = "自動更新は停止中"
	m.status.Advice = reason
	m.status.Next = time.Time{}
}

func (m *Monitor) step(stage, hint string) {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.status.Phase = stage
	m.status.Advice = hint
}

func (m *Monitor) release(r Release) {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.status.Latest = r.Tag
	m.status.ReleaseConfirmedAt = m.now()
	m.status.ReleaseConfirmedThisAttempt = true
	m.status.ReleaseURL = m.link(r.Tag)
	text := []rune(strings.TrimSpace(r.Body))
	if len(text) > 1200 {
		text = append(text[:1200], '…')
	}
	m.status.Notes = string(text)
}

// Attempt records timing and the outcome, leaving retry and restart policy to Schedule.
func (m *Monitor) Attempt(ctx context.Context, apply func(context.Context) (Result, error)) (Result, error) {
	m.mu.Lock()
	m.status = Status{Current: m.status.Current, Latest: m.status.Latest, Notes: m.status.Notes, ReleaseURL: m.status.ReleaseURL, ReleaseConfirmedAt: m.status.ReleaseConfirmedAt, Started: m.now(), Busy: true, Phase: "更新設定を確認中", Advice: "設定と GitHub の認証方法を確認してください。"}
	m.mu.Unlock()
	result, err := apply(ctx)
	m.mu.Lock()
	defer m.mu.Unlock()
	s := &m.status
	s.Finished = m.now()
	s.Busy = false
	s.Next = s.Finished.Add(m.interval)
	switch {
	case err != nil:
		s.Failed = true
		s.Phase = "失敗した工程 ｜ " + strings.TrimSuffix(s.Phase, "中")
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded) {
			s.Advice = "制限時間内に完了しませんでした。通信状況と端末の負荷を確認してください。"
		}
	case result.Updated:
		s.Phase = "適用済み・再起動待ち"
		s.Advice = "再起動後に実行中の版を確認してください。"
		s.Next = time.Time{}
	default:
		s.Phase = "更新の必要なし"
		s.Advice = ""
	}
	return result, err
}
