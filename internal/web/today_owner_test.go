package web

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/store"
)

func TestTodayUnavailableOwnerSelection(t *testing.T) {
	srv, db := newFindingsAPITestServer(t)
	id := seedConsoleDependabot(t, db, "service", 1, "CVE-2099-0001")
	at := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	srv.consoleNow = func() time.Time { return at.Add(time.Hour) }
	const notice = "選択した担当グループは現在の監視範囲にありません。担当を選び直してください。"
	read := func(query string) string {
		t.Helper()
		return nativeConsoleRequest(t, srv, http.MethodGet, "/security?today=1"+query, http.StatusOK)
	}
	active := func(query, option string) {
		t.Helper()
		body := read(query)
		if !strings.Contains(body, "対応候補 1 件") || !strings.Contains(body, id) || !strings.Contains(body, option) || strings.Contains(body, notice) {
			t.Errorf("valid owner selection not retained: %s", query)
		}
	}
	stale := func(query, option string) {
		t.Helper()
		body := read(query)
		if !strings.Contains(body, "対応候補 0 件") || strings.Contains(body, id) {
			t.Errorf("unavailable group must preserve empty filtered results: %s", query)
		}
		if !strings.Contains(body, option) || !strings.Contains(body, notice) {
			t.Errorf("unavailable group must remain selected and explain the empty state: %s", query)
		}
	}

	active("", `<option value="">すべて</option>`)
	active("&owner=0", `<option value="0" selected>未割当</option>`)
	stale("&owner=1", `<option value="1" selected>現在存在しない担当グループ 1</option>`)
	stale("&owner=999", `<option value="999" selected>現在存在しない担当グループ 999</option>`)

	c, err := db.RecordInvestigation(t.Context(), store.InvestigationChange{
		Action: "create", Actor: "analyst", Reason: "review", Findings: []string{id},
		Name: "case", Owner: "team-private", Due: at.Add(12 * time.Hour),
	}, at)
	if err != nil {
		t.Fatal(err)
	}
	active("&owner=1", `<option value="1" selected>担当グループ 1</option>`)
	if body := read("&owner=1"); strings.Contains(body, "team-private") {
		t.Error("owner identity must not be disclosed")
	}

	if _, err := db.RecordInvestigation(t.Context(), store.InvestigationChange{
		Action: "update", ID: c.ID, Revision: 1, Actor: "analyst", Reason: "done", Status: "closed",
	}, at.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	stale("&owner=1", `<option value="1" selected>現在存在しない担当グループ 1</option>`)
	active("&owner=0", `<option value="0" selected>未割当</option>`)
}
