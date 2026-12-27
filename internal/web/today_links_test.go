package web

import (
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/adapter"
	"github.com/g-kari/dependabot-alert-notice/internal/config"
	"github.com/g-kari/dependabot-alert-notice/internal/model"
	"github.com/g-kari/dependabot-alert-notice/internal/store"
)

func todayRepositoryLinks(t *testing.T) (*Server, map[string]string) {
	t.Helper()
	srv, db := newFindingsAPITestServer(t)
	srv.cfg.Targets = []config.Target{{Owner: "alpha"}, {Owner: "beta"}}
	at := time.Date(2026, 11, 9, 0, 0, 0, 0, time.UTC)
	srv.consoleNow = func() time.Time { return at.Add(2 * time.Hour) }
	labels := map[string]string{}
	for _, alert := range []struct {
		owner    string
		number   int
		manifest string
	}{
		{"alpha", 42, "app/package-lock.json"},
		{"beta", 42, "app/package-lock.json"},
		{"alpha", 43, "lib/package-lock.json"},
		{"alpha", 44, "app/package-lock.json"},
	} {
		record := model.AlertRecord{Alert: model.Alert{
			Owner: alert.owner, Repo: "same", Number: alert.number, ManifestPath: alert.manifest, State: "open",
			CVEID: "CVE-2099-0001", PackageName: "synthetic", Severity: model.SeverityHigh,
			CreatedAt: at, UpdatedAt: at,
		}}
		if _, err := db.SaveObservedWithError(t.Context(), &record); err != nil {
			t.Fatal(err)
		}
		normalized, err := adapter.NormalizeDependabot(record, "synthetic", at)
		if err != nil {
			t.Fatal(err)
		}
		id := normalized.Finding.ID
		labels[id] = "#" + strconv.Itoa(alert.number) + " ／ " + alert.owner + "/same"
		c, err := db.RecordInvestigation(t.Context(), store.InvestigationChange{
			Action: "create", Name: "private-name", Owner: "private-owner",
			Actor: "private-actor", Reason: "private-reason", Due: at.Add(3 * time.Hour), Findings: []string{id},
		}, at)
		if err != nil {
			t.Fatal(err)
		}
		_, err = db.RecordInvestigation(t.Context(), store.InvestigationChange{
			Action: "exception", ID: c.ID, Revision: 1, Target: id,
			Actor: "private-actor", Reason: "private-reason",
			Approver: "private-reviewer", Evidence: "private-evidence", Control: "private-control",
			Review: "private-review", Until: at.Add(time.Hour),
		}, at)
		if err != nil {
			t.Fatal(err)
		}
	}
	return srv, labels
}

func TestTodayLinksDistinguishRepositoryOwnersAndAlertNumbers(t *testing.T) {
	srv, labels := todayRepositoryLinks(t)
	if len(labels) != 4 {
		t.Fatal("expected distinct findings")
	}
	for _, path := range []string{"/security?today=1", "/security?today=1&due=review"} {
		body := nativeConsoleRequest(t, srv, "GET", path, 200)
		if strings.Count(body, "例外期限切れ") != 4 || strings.Contains(body, "private-") {
			t.Errorf("%s: expected four expired exceptions without private case data", path)
		}
		for id, suffix := range labels {
			_, tail, found := strings.Cut(body, `<a href="/findings/`+id+`">`)
			label, _, closed := strings.Cut(tail, "</a>")
			if !found || !closed || !strings.Contains(label, "CVE-2099-0001") || !strings.HasSuffix(label, " "+suffix) {
				t.Errorf("%s: link for %s should identify %s and CVE, got %q", path, id, suffix, label)
			}
		}
	}
}
