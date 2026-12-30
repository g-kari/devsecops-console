import assert from 'node:assert/strict';
import { chromium, firefox } from 'playwright';

const origin = process.argv[2];
const prefix = 'm'.repeat(38);
const repo = 'w'.repeat(100);
for (const engine of [firefox, chromium]) {
  const browser = await engine.launch(engine === chromium ? { executablePath: process.env.CHROME_PATH } : {});
  try {
    const page = await browser.newPage({ viewport: { width: 320, height: 160 }, serviceWorkers: 'block' });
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
          const visible = (r, pad = 0) => r.top >= pad && r.bottom + pad <= innerHeight &&
            r.left >= pad && r.right + pad <= innerWidth;
          const state = row.querySelector('.settings-actions span');
          // Measure the distinguishing character itself, even if the original path wraps.
          const tail = [...row.querySelectorAll('strong, div[aria-hidden]')].some(label => {
            if (!label.textContent.startsWith(owner + '/')) return false;
            const range = document.createRange();
            range.setStart(label.firstChild, owner.length - 1);
            range.setEnd(label.firstChild, owner.length);
            return visible(range.getBoundingClientRect());
          });
          return {
            tail, state: visible(state.getBoundingClientRect()) && state.textContent,
            outlined: ring >= 5 && visible(button.getBoundingClientRect(), ring),
            fits: document.documentElement.scrollWidth <= innerWidth,
          };
        }, owner);
        assert.deepEqual(result, { tail: true, state, outlined: true, fits: true },
          [engine.name(), suffix, reverse, JSON.stringify(result)].join(' '));
      }
    }
    assert.deepEqual(unexpected, []);
  } finally {
    await browser.close();
  }
}
console.log('Repository identity passed');
