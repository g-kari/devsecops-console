package updater

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestMonitorReportsOnlyValidatedReleasesAndRetries(t *testing.T) {
	m := NewMonitor("v1.0.0", "org/repo", time.Hour)
	if m.Snapshot().Next.IsZero() || m.Snapshot().Latest != "" {
		t.Fatal("initial wait")
	}
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	m.now = func() time.Time { return now }
	f := &fakeSource{release: Release{Tag: "v1.1.0", Body: strings.Repeat("新", 1300)}}
	u := Updater{Current: "v1.0.0", Monitor: m, Source: f, OS: "windows", Arch: "amd64"}
	_, err := m.Attempt(t.Context(), u.Apply)
	s := m.Snapshot()
	if err == nil || !s.Failed || s.Busy || !strings.Contains(s.Phase, "配布ファイル") || !s.Next.Equal(now.Add(time.Hour)) || len([]rune(s.Notes)) != 1201 || s.ReleaseURL != "https://github.com/org/repo/releases/tag/v1.1.0" || f.downloads != 0 {
		t.Fatal("missing assets or status")
	}
	confirmed := s.ReleaseConfirmedAt
	now = now.Add(time.Hour)
	f.release.Draft = true
	f.release.Body = "unpublished"
	if _, err = m.Attempt(t.Context(), u.Apply); err == nil || m.Snapshot().Notes != s.Notes || m.Snapshot().Latest != s.Latest || !m.Snapshot().ReleaseConfirmedAt.Equal(confirmed) || m.Snapshot().ReleaseConfirmedThisAttempt {
		t.Fatal("unpublished notes must not replace historical validated information")
	}
	f.release = Release{Tag: "v1.0.0"}
	if _, err = m.Attempt(t.Context(), u.Apply); err != nil || m.Snapshot().Failed || m.Snapshot().Phase != "更新の必要なし" || !m.Snapshot().ReleaseConfirmedThisAttempt || !m.Snapshot().ReleaseConfirmedAt.Equal(now) || m.Snapshot().Notes != "" || m.Snapshot().Latest != "v1.0.0" {
		t.Fatal("recovery")
	}
	_, err = m.Attempt(t.Context(), func(context.Context) (Result, error) {
		if !m.Snapshot().Busy || !m.Snapshot().Next.IsZero() || m.Snapshot().Latest != "v1.0.0" || m.Snapshot().ReleaseConfirmedThisAttempt {
			t.Fatal("not busy")
		}
		now = now.Add(time.Minute)
		return Result{}, context.DeadlineExceeded
	})
	if !errors.Is(err, context.DeadlineExceeded) || !strings.Contains(m.Snapshot().Advice, "制限時間") || !m.Snapshot().Next.Equal(now.Add(time.Hour)) {
		t.Fatal("timeout")
	}
	_, err = m.Attempt(t.Context(), func(context.Context) (Result, error) {
		m.release(Release{Tag: "v1.1.0"})
		return Result{Updated: true}, nil
	})
	if err != nil || m.Snapshot().Current != "v1.0.0" || !m.Snapshot().Next.IsZero() || !strings.Contains(m.Snapshot().Phase, "再起動待ち") {
		t.Fatal("restart pending")
	}
	m.Disable("無効")
	if !m.Snapshot().Next.IsZero() || m.Snapshot().Advice != "無効" {
		t.Fatal("disabled")
	}
}
