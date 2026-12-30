package web

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// Pin the complete rendered element independently of the template.
const boardHistoryScript = `<script id="action-history" data-cfasync="false">
  document.addEventListener('click', event => {
    const link = document.activeElement;
    const pointer = event.pointerType ?? event.detail;
    if (pointer || event.defaultPrevented || event.ctrlKey || event.metaKey || event.shiftKey || event.altKey ||
        !link.matches('article.finding-target .finding-jumps a:first-child') || !link.contains(event.target)) return;
    history.replaceState({ ...history.state, boardDetail: link.closest('article').id }, '');
  });
  window.addEventListener('pageshow', event => {
    if (event.persisted) {
      const row = document.getElementById(history.state?.boardDetail) || document.activeElement.closest('article.finding-target');
      const detail = row?.querySelector('.finding-jumps a:first-child');
      const anchor = detail || document.querySelector('.finding-work-summary strong');
      if (!anchor.nextElementSibling?.classList.contains('board-history')) {
        const notice = document.createElement('strong');
        notice.className = 'board-history';
        notice.setAttribute('role', 'status');
        anchor.after(notice);
        notice.textContent = '履歴表示・再読み込みで最新に';
      }
    }
    if (!history.state?.boardDetail) return;
    const { boardDetail, ...rest } = history.state;
    history.replaceState(rest, '');
    if (event.persisted || performance.getEntriesByType('navigation')[0]?.type !== 'back_forward') return;
    requestAnimationFrame(() => {
      if (document.activeElement !== document.body) return;
      const link = document.getElementById(boardDetail)?.querySelector('.finding-jumps a:first-child');
      if (!link) return;
      const { x, y, width, height } = link.getBoundingClientRect();
      if (link.contains(document.elementFromPoint(x + width / 2, y + height / 2))) {
        link.focus({ preventScroll: true });
      }
    });
  });
</script>`

const emptyBoardHistoryScript = `<script id="empty-action-history" data-cfasync="false">
  window.addEventListener('pageshow', event => {
    if (!event.persisted) return;
    const count = document.getElementById('empty-page-count');
    if (!count) return;
    const notice = document.createElement('strong');
    notice.className = 'board-history';
    notice.setAttribute('role', 'status');
    count.replaceWith(notice);
    notice.textContent = '履歴表示・再読み込みで最新に';
  });
</script>`

func TestEmptyBoardPinsHistoryNoticeOnlyOnSuccess(t *testing.T) {
	srv, _ := newFindingsAPITestServer(t)
	for _, path := range []string{"/findings/actions", "/findings/actions?cve=CVE-2099-0001"} {
		body := nativeConsoleRequest(t, srv, http.MethodGet, path, http.StatusOK)
		if !strings.Contains(body, emptyBoardCount) {
			t.Errorf("%s: missing empty page count for history notice", path)
		}
	}
	for _, status := range []int{http.StatusBadRequest, http.StatusInternalServerError} {
		if nativeScriptsAllowed(http.MethodGet, "/findings/actions", status, emptyBoardCount+emptyBoardHistoryScript) {
			t.Errorf("history helper accepted on HTTP %d", status)
		}
	}
}

// Run with DEVSECOPS_BOARD_BROWSER=1 and design-system Playwright, Firefox and Chromium installed.
func TestFindingActionHistoryBrowser(t *testing.T) {
	if os.Getenv("DEVSECOPS_BOARD_BROWSER") != "1" {
		t.Skip("requires design-system Playwright, Firefox and Chromium")
	}
	srv, db := newFindingsAPITestServer(t)
	for i := 1; i <= 10; i++ {
		seedConsoleDependabot(t, db, fmt.Sprintf("repo-%02d", i), i, "CVE-2099-0001")
	}
	h := srv.Handler()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || !strings.HasPrefix(r.URL.Path, "/findings/") {
			http.NotFound(w, r)
			return
		}
		h.ServeHTTP(w, r)
	}))
	defer server.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "node", "../../design-system/test/board-history.mjs", server.URL)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("board history: %v\n%s", err, out)
	}
	t.Logf("%s", out)
}
