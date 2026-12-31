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
    const press = key => page.keyboard.press(key);
    async function checkAction(suffix, phase) {
      const owner = prefix + suffix;
      const state = suffix === 'b' ? '監視中' : '対象外';
      const action = suffix === 'b' ? 'を対象外にする' : 'の監視を再開';
      const name = owner + '/' + repo + ' ' + action;
      const result = await page.evaluate(owner => {
        const button = document.activeElement;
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
        [browser.browserType().name(), page.viewportSize().width, page.viewportSize().height, suffix, phase, JSON.stringify(result)].join(' '));
      const focused = page.getByRole('button', { name, exact: true }).and(page.locator(':focus-visible'));
      assert.equal(await focused.count(), 1, name);
    }
    async function checkSettled(suffix, direction) {
      await checkAction(suffix, direction);
      // Observe late scroll movement only after checking the first frame.
      await page.waitForTimeout(415);
      await checkAction(suffix, direction + ' settled');
    }
    for (const height of width === 640 ? [160, 150, 155] : [160]) {
      await page.setViewportSize({ width, height });
      await page.goto('about:blank');
      await page.goto(origin + '/settings#observed-repos');
      if (width === 640) await page.evaluate(() => document.documentElement.dataset.theme = 'dark');
      await tabThroughRows(checkSettled);
    }
    async function tabThroughRows(check) {
      // From the section, Tab through search and a to b without preparing the scroll position.
      await press('Tab');
      await press('Tab');
      await press('Tab');
      await check('b', 'forward');
      await press('Tab');
      await check('c', 'forward');
      await press('Shift+Tab');
      await check('b', 'reverse');
      await press('Tab');
      await press('Tab');
      await press('Shift+Tab');
      await check('c', 'reverse');
    }
    const resize = async height => {
      await page.setViewportSize({ width, height });
      await page.evaluate(() => new Promise(resolve => {
        requestAnimationFrame(() => requestAnimationFrame(() => resolve()));
      }));
    };
    await resize(800);
    await page.goto('about:blank');
    await page.goto(origin + '/settings#observed-repos');
    await press('Tab');
    await press('Tab');
    for (const [suffix, direction] of [['b', 'Tab'], ['c', 'Tab'], ['b', 'Shift+Tab'], ['c', 'Shift+Tab']]) {
      if (suffix === 'c' && direction === 'Shift+Tab') {
        await press('Tab');
        await press('Tab');
      }
      await press(direction);
      for (const height of [150, 800, 160, 220, 800]) {
        await resize(height);
        await checkAction(suffix, 'resize ' + direction);
        const hints = await page.locator('#list-repos div[aria-hidden]').count();
        assert.ok(hints <= (height === 800 ? 0 : 1), 'stale repository hints');
      }
    }
    // A user who has scrolled away from the action should stay where they are.
    await page.evaluate(() => scrollTo({ top: 0, behavior: 'instant' }));
    await resize(150);
    assert.equal(await page.evaluate(() => scrollY), 0);
    // Keep the viewport fixed while increasing text and rem-based spacing together.
    const textWidth = width === 320 ? 320 : 1440;
    const sizes = [[160, 100], [160, 150], [160, 200]];
    // Exercise wider Japanese glyph advances even on machines with narrower fallback fonts.
    if (textWidth === 320) sizes.unshift([160, 200, true]);
    // With CJK fonts the longer action can wrap below its status and hide both suffixes.
    if (textWidth === 320) sizes.push([150, 200], [155, 200], [165, 200]);
    for (const [height, percent, wider] of sizes) {
      await page.setViewportSize({ width: textWidth, height });
      await page.goto('about:blank');
      await page.goto(origin + '/settings#observed-repos');
      if (wider) await page.addStyleTag({ content: '#list-repos .btn-reject { letter-spacing: 0.5px }' });
      const size = await page.evaluate(percent => {
        document.documentElement.style.fontSize = percent + '%';
        return getComputedStyle(document.querySelector('#list-repos strong')).fontSize;
      }, percent);
      assert.equal(size, 16 * percent / 100 + 'px');
      await tabThroughRows((suffix, direction) => checkAction(suffix, percent + (wider ? '% wider ' : '% ') + direction));
    }
    assert.deepEqual(unexpected, []);
    console.log('Repository identity passed ' + browser.browserType().name() + ' ' + width);
  } finally {
    await page.close();
  }
}
