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

func TestIsRepoActiveAtFixedCalendarBoundaries(t *testing.T) {
	now := time.Date(2026, time.March, 31, 12, 0, 0, 0, time.FixedZone("JST", 9*60*60))
	cutoff := now.AddDate(0, -1, 0)
	// February 31 normalizes into March. The original strict cutoff
	// excludes both equal timestamps and earlier pushes in March.
	if cutoff.Month() != time.March || cutoff.Day() != 3 {
		t.Fatalf("unexpected normalized cutoff: %v", cutoff)
	}
	oldest, err := time.Parse(time.RFC3339, "0000-01-01T00:00:00+14:00")
	if err != nil {
		t.Fatal(err)
	}
	maxMonths := int(^uint(0) >> 1)
	for _, tc := range []struct {
		name   string
		pushed time.Time
		months int
		want   bool
	}{
		{"normalized month before", cutoff.Add(-time.Nanosecond), 1, false},
		{"normalized month equal", cutoff, 1, false},
		{"normalized month after in another offset", cutoff.Add(time.Nanosecond).UTC(), 1, true},
		{"same push month still before normalized cutoff", time.Date(2026, time.March, 1, 0, 0, 0, 0, now.Location()), 1, false},
		{"two-month window reaches the earlier push", time.Date(2026, time.March, 1, 0, 0, 0, 0, now.Location()), 2, true},
		{"oldest known valid RFC3339 at max int", oldest, maxMonths, true},
		{"oldest known valid RFC3339 not in short window", oldest, 12, false},
		{"unknown at max int", time.Time{}, maxMonths, false},
		{"unknown with disabled filter", time.Time{}, 0, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := isRepoActiveAt(tc.pushed, tc.months, now); got != tc.want {
				t.Errorf("isRepoActiveAt(%v, %d) = %v, want %v", tc.pushed, tc.months, got, tc.want)
			}
		})
	}
}

// Compare against the old, safe calculation across month boundaries and
// offset conversion. Large but calculation-safe values retain the same
// selection rule; only values capable of overflow need the new guard.
func TestIsRepoActiveAtMatchesSafeCalendarCalculation(t *testing.T) {
	for _, now := range []time.Time{
		time.Date(2024, time.March, 31, 12, 0, 0, 0, time.UTC),
		time.Date(2026, time.January, 31, 12, 0, 0, 0, time.FixedZone("JST", 9*60*60)),
		time.Date(9999, time.December, 31, 0, 0, 0, 0, time.FixedZone("UTC+14", 14*60*60)),
	} {
		for _, months := range []int{1, 2, 3, 6, 12, 24, 120024} {
			cutoff := now.AddDate(0, -months, 0)
			for _, pushedAt := range []time.Time{
				cutoff.Add(-time.Nanosecond),
				cutoff,
				cutoff.Add(time.Nanosecond).UTC(),
				cutoff.AddDate(0, 2, 0).UTC(),
				cutoff.AddDate(0, -2, 0),
				now,
			} {
				if pushedAt.IsZero() || pushedAt.Year() < 0 || pushedAt.Year() > 9999 {
					continue // source dates have a four-digit RFC3339 year
				}
				want := pushedAt.After(cutoff)
				if got := isRepoActiveAt(pushedAt, months, now); got != want {
					t.Errorf("now=%v push=%v months=%d: got %v, want %v", now, pushedAt, months, got, want)
				}
			}
		}
	}
}
