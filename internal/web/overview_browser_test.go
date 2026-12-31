package web

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// Pin the complete script independently from the rendered overview.
const overviewHistoryScript = `<script id="overview-history" data-cfasync="false">
(() => {
  const links = () => document.querySelectorAll('.console-severe-item h3 a');
  for (const link of links()) {
    link.addEventListener('click', event => {
      if (event.defaultPrevented || event.button || event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) return;
      history.replaceState({ ...history.state, overviewFinding: link.pathname, overviewWidth: innerWidth }, '');
    });
  }

  function currentFinding(path) {
    return Array.from(links()).find(a => a.getAttribute('href') === path &&
      a.getClientRects().length && getComputedStyle(a).visibility === 'visible');
  }

  function offerReturn(link, path) {
    const button = document.createElement('button');
    button.type = 'button';
    button.className = 'finding-skip';
    button.textContent = '直前に開いた検出に戻る';
    const pending = new AbortController();
    const dismiss = () => {
      pending.abort();
      button.remove();
    };
    for (const type of ['keydown', 'focusin', 'pointerdown', 'touchstart', 'wheel', 'resize', 'pagehide']) {
      window.addEventListener(type, e => {
        if (e.type === 'keydown' && !['PageUp', 'PageDown', 'Home', 'End', 'ArrowUp', 'ArrowDown', ' '].includes(e.key)) return;
        if (e.target !== button) dismiss();
      }, { capture: true, signal: pending.signal });
    }
    button.addEventListener('click', () => {
      dismiss();
      if (currentFinding(path) !== link) return;
      link.scrollIntoView({ block: 'center', behavior: 'instant' });
      link.focus({ preventScroll: true });
    });
    document.body.prepend(button);
  }

  const cancel = new AbortController();
  for (const type of ['keydown', 'pointerdown', 'wheel', 'touchstart', 'focusin', 'pagehide']) {
    window.addEventListener(type, () => cancel.abort(), { capture: true, signal: cancel.signal });
  }
  window.addEventListener('pageshow', event => {
    if (event.persisted) {
      document.getElementById('overview-snapshot').textContent = '前回表示。最新は再読み込み。';
      document.getElementById('severe-heading').textContent = '前回表示時の重大な検出';
      for (const label of document.querySelectorAll('[data-snapshot]')) label.hidden = false;
      for (const link of links()) link.setAttribute('aria-describedby', 'overview-snapshot');
    }
    const path = history.state?.overviewFinding;
    if (!path) return cancel.abort();
    const state = { ...history.state };
    const width = state.overviewWidth;
    delete state.overviewWidth;
    delete state.overviewFinding;
    history.replaceState(state, '');
    // BFCache keeps keyboard focus even when reflow moves it outside the viewport.
    if (event.persisted && !location.hash && width && width !== innerWidth) {
      const link = currentFinding(path);
      if (link === document.activeElement && link.matches(':focus-visible')) {
        const box = link.getBoundingClientRect();
        const style = getComputedStyle(link);
        const edge = parseFloat(style.outlineWidth) + parseFloat(style.outlineOffset);
        const notice = link.closest('article').querySelector('[data-snapshot]');
        if (box.top < edge || box.bottom > innerHeight - edge || notice.getBoundingClientRect().top < 0) {
          link.scrollIntoView({ block: 'center', behavior: 'instant' });
        }
      }
    }
    if (event.persisted || location.hash || performance.getEntriesByType('navigation')[0]?.type !== 'back_forward') return cancel.abort();

    requestAnimationFrame(() => {
      if (cancel.signal.aborted) return;
      cancel.abort();
      if (document.activeElement !== document.body) return;
      const link = currentFinding(path);
      if (!link) return;
      const box = link.getBoundingClientRect();
      if (box.width && box.height && box.top >= 0 && box.bottom <= innerHeight && box.left >= 0 && box.right <= innerWidth) {
        link.focus({ preventScroll: true });
      } else if (width && width !== innerWidth && (box.bottom <= 0 || box.top >= innerHeight)) {
        offerReturn(link, path);
      }
    });
  });
})();
</script>`

func TestOverviewOnlyAllowsExactHistoryScript(t *testing.T) {
	const row = `<article class="console-severe-item"></article>`
	const overview = row + overviewHistoryScript
	for _, tc := range []struct {
		path, body string
		allowed    bool
	}{
		{"/security", overview, true},
		{"/security", row, false},
		{"/security", overviewHistoryScript, false},
		{"/security", overview + overviewHistoryScript, false},
		{"/security", overview + "<ScRiPt></ScRiPt>", false},
		{"/security", strings.Replace(overview, "preventScroll", "changed", 1), false},
		{"/findings", overview, false},
		{"/assets", overview, false},
	} {
		if got := nativeScriptsAllowed(http.MethodGet, tc.path, http.StatusOK, tc.body); got != tc.allowed {
			t.Errorf("%s: allowed=%t, want %t", tc.path, got, tc.allowed)
		}
	}
}

func TestOverviewHistoryBrowser(t *testing.T) {
	if os.Getenv("DEVSECOPS_OVERVIEW_BROWSER") != "1" {
		t.Skip("overview browser test not requested")
	}
	srv, db := newFindingsAPITestServer(t)
	boundary := browserQAConfigure(srv, time.Date(2026, 11, 9, 12, 0, 0, 0, time.UTC))
	for i := 1; i <= 8; i++ {
		seedConsoleDependabot(t, db, fmt.Sprintf("service%d", i), i, fmt.Sprintf("CVE-2099-%04d", i))
	}
	server, audit := browserQAServer(t, srv, false)
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
	defer cancel()
	out, err := exec.CommandContext(ctx, "node", "../../design-system/test/overview-history.mjs", server.URL).CombinedOutput()
	t.Logf("%s", out)
	if err != nil {
		t.Errorf("overview history: %v", err)
	}
	audit.mu.Lock()
	defer audit.mu.Unlock()
	boundary.mu.Lock()
	defer boundary.mu.Unlock()
	if len(audit.Violations) != 0 || len(boundary.calls) != 0 {
		t.Errorf("unexpected requests %v or actions %v", audit.Violations, boundary.calls)
	}
}

// Run with DEVSECOPS_OVERVIEW_BROWSER=1 after installing design-system dependencies.
func TestOverviewBrowser(t *testing.T) {
	if os.Getenv("DEVSECOPS_OVERVIEW_BROWSER") != "1" {
		t.Skip("overview browser test not requested")
	}
	at := time.Date(2026, 11, 9, 12, 0, 0, 0, time.UTC)
	args := []string{"../../design-system/test/overview.mjs"}
	for _, name := range []string{"normal", "empty", "partial"} {
		srv, db := newFindingsAPITestServer(t)
		boundary := browserQAConfigure(srv, at)
		id := ""
		if name != "empty" {
			id = seedConsoleDependabot(t, db, "service", 1, "CVE-2099-0001")
		}
		if name == "partial" {
			if _, err := db.StartIngestRun(t.Context(), "synthetic_unknown_source", "synthetic", at); err != nil {
				t.Fatal(err)
			}
		}
		server, audit := browserQAServer(t, srv, false)
		args = append(args, name, server.URL, id)
		t.Cleanup(func() {
			audit.mu.Lock()
			defer audit.mu.Unlock()
			boundary.mu.Lock()
			defer boundary.mu.Unlock()
			if len(audit.Violations) != 0 || len(boundary.calls) != 0 {
				t.Errorf("%s: unexpected requests %v or actions %v", name, audit.Violations, boundary.calls)
			}
		})
	}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	out, err := exec.CommandContext(ctx, "node", args...).CombinedOutput()
	t.Logf("%s", out)
	if err != nil {
		t.Fatalf("overview browser: %v", err)
	}
}
