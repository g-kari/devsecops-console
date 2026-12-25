package github

import (
	"testing"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/model"
)

func TestIsRepoActiveExtremeMonths(t *testing.T) {
	maxMonths := int(^uint(0) >> 1)
	oldest, err := time.Parse(time.RFC3339, "0000-01-01T00:00:00+14:00")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	for _, tc := range []struct {
		name   string
		pushed time.Time
		months int
		want   bool
	}{
		{"max int recent known push", now.AddDate(0, -1, 0), maxMonths, true},
		{"max int oldest RFC3339 push", oldest, maxMonths, true},
		{"large finite month count", oldest, 120024, true},
		{"unknown remains excluded at max int", time.Time{}, maxMonths, false},
		{"disabled filter includes unknown", time.Time{}, 0, true},
		{"ordinary within window", now.AddDate(0, -5, 0), 6, true},
		{"ordinary outside window", now.AddDate(0, -7, 0), 6, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := isRepoActive(tc.pushed, tc.months); got != tc.want {
				t.Errorf("isRepoActive(%v, %d) = %v, want %v", tc.pushed, tc.months, got, tc.want)
			}
		})
	}
}

func TestFilterAlertsByExtremeActivityWindow(t *testing.T) {
	known := time.Date(2020, time.January, 1, 0, 0, 0, 0, time.UTC)
	repos := []repoListItem{
		{Name: "known", PushedAt: known},
		{Name: "unknown", PushedAt: time.Time{}},
		{Name: "archived", PushedAt: known, IsArchived: true},
	}
	alerts := []model.Alert{
		{Repo: "known"},
		{Repo: "unknown"},
		{Repo: "archived"},
		{Repo: "missing"},
	}
	got := filterAlertsByActiveRepos(alerts, repos, int(^uint(0)>>1))
	if len(got) != 1 || got[0].Repo != "known" {
		t.Fatalf("filtered repo list = %v; want only the known nonarchived repo", got)
	}
}
