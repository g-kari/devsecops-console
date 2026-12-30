import assert from 'node:assert/strict';

const prefix = 'm'.repeat(38);
const repo = 'w'.repeat(92) + 'END12345';
export async function checkIdentity(browser, origin, width) {
  const page = await browser.newPage({ viewport: { width, height: 160 }, serviceWorkers: 'block' });
  try {
    page.setDefaultTimeout(5000);
    const unexpected = [];
    await page.route('**/*', route => {
      const request = route.request();
      if (new URL(request.url()).origin === origin && request.method() === 'GET') return route.continue();
      unexpected.push(request.method());
      return route.abort();
    });
    await page.goto(origin + '/settings#observed-repos');
    const buttons = page.locator('#list-repos .settings-actions button');
    if (width === 640) await page.evaluate(() => document.documentElement.dataset.theme = 'dark');
    // Finish the fragment scroll before testing Tab. Chromium can otherwise apply
    // a pending smooth-scroll frame after the keyboard focus has already moved.
    await page.locator('#observed-repos').evaluate(section => {
      section.scrollIntoView({ block: 'start', behavior: 'instant' });
      return new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)));
    });
    for (const [i, suffix, state, action] of [
      [1, 'b', '監視中', 'を対象外にする'],
      [2, 'c', '対象外', 'の監視を再開'],
    ]) {
      const owner = prefix + suffix;
      const name = owner + '/' + repo + ' ' + action;
      for (const reverse of [false, true]) {
        await buttons.nth(i + (reverse ? 1 : -1)).focus();
        await page.keyboard.press(reverse ? 'Shift+Tab' : 'Tab');
        const focused = page.getByRole('button', { name, exact: true }).and(page.locator(':focus-visible'));
        const result = await focused.evaluate((button, owner) => {
          const row = button.closest('li');
          const style = getComputedStyle(button);
          const ring = parseFloat(style.outlineWidth) + parseFloat(style.outlineOffset);
          const visible = (r, pad = 0) => r.width > 0 && r.height > 0 && r.top >= pad && r.bottom + pad <= innerHeight &&
            r.left >= pad && r.right + pad <= innerWidth;
          const state = row.querySelector('.settings-actions span');
          // Both suffixes must be visible in the focused row, including wrapped fragments.
          const tail = [...row.querySelectorAll('strong, div[aria-hidden]')].some(label => {
            const text = label.textContent;
            if (!text.startsWith(owner + '/') || !text.endsWith('END12345')) return false;
            const range = document.createRange();
            range.setStart(label.firstChild, owner.length - 1);
            range.setEnd(label.firstChild, owner.length);
            if (!visible(range.getBoundingClientRect())) return false;
            range.setStart(label.firstChild, text.length - 8);
            range.setEnd(label.firstChild, text.length);
            const lines = [...range.getClientRects()];
            return lines.length > 0 && lines.every(rect => visible(rect));
          });
          return {
            tail, state: visible(state.getBoundingClientRect()) && state.textContent,
            outlined: ring >= 5 && visible(button.getBoundingClientRect(), ring),
            fits: document.documentElement.scrollWidth <= innerWidth,
          };
        }, owner);
        assert.deepEqual(result, { tail: true, state, outlined: true, fits: true },
          [browser.browserType().name(), width, suffix, reverse, JSON.stringify(result)].join(' '));
      }
    }
    assert.deepEqual(unexpected, []);
    console.log('Repository identity passed ' + browser.browserType().name() + ' ' + width);
  } finally {
    await page.close();
  }
}
