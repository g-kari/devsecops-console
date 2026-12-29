import assert from 'node:assert/strict';
import { chromium, firefox, webkit } from 'playwright';

const origin = process.argv[2];
const start = origin + '/assets?limit=20&provider=github&q=service';
const failures = [];

async function position(page) {
  return page.evaluate(() => {
    const link = document.activeElement;
    const { x, y, width, height } = link.getBoundingClientRect();
    return {
      scroll: scrollY, x, y, width, height,
      focus: link.id || link.rel || link.tagName,
      visible: x + width > 0 && x < innerWidth && y + height > 0 && y < innerHeight,
      lastFiveVisible: [...document.querySelectorAll('tbody tr')].slice(-5).every(row => {
        const rect = row.getBoundingClientRect();
        return rect.bottom > 0 && rect.top < innerHeight;
      }),
      persisted: window.persisted,
    };
  });
}

async function turn(page, rel) {
  const link = page.locator('nav.pagination [rel=' + rel + ']');
  await link.focus();
  await link.scrollIntoViewIfNeeded();
  const before = await position(page);
  assert.equal(before.focus, rel);
  assert.ok(before.visible);
  const target = await link.evaluate(a => a.href);
  await page.keyboard.press('Enter');
  await page.waitForURL(target);
  const query = new URL(target).searchParams;
  assert.equal(query.get('provider'), 'github');
  assert.equal(query.get('q'), 'service');
  assert.equal(query.get('limit'), '20');
  const after = await position(page);
  assert.equal(after.focus, await page.locator('tbody a').first().getAttribute('id'));
  assert.ok(after.visible);
  return { before, after };
}

async function historyStep(page, direction, offset, cached) {
  await page[direction]({ waitUntil: cached ? 'commit' : 'load' });
  assert.equal(new URL(page.url()).searchParams.get('offset'), String(offset));
  await page.waitForFunction(() => window.persisted !== undefined);
  const state = await position(page);
  if (cached) assert.equal(state.persisted, true, 'expected real BFCache restoration');
  return state;
}

async function checkHistory(page, cached) {
  await turn(page, 'next');
  const third = await turn(page, 'next');
  const back = await historyStep(page, 'goBack', 20, cached);
  const forward = await historyStep(page, 'goForward', 40, cached);
  await page.keyboard.press('Enter');
  if (forward.focus !== 'BODY') {
    assert.equal(forward.focus, third.after.focus);
    await page.waitForURL(u => u.pathname === '/assets/' + forward.focus.slice('asset-link-'.length));
    await historyStep(page, 'goBack', 40, cached);
  }
  const returned = await historyStep(page, 'goBack', 20, cached);
  const url = page.url();
  await page.keyboard.press('Enter');
  if (returned.focus !== 'BODY') await page.waitForURL(u => u.href !== url);
  console.log(JSON.stringify({ third, back, forward, returned, opened: page.url() }));
  assert.equal(new URL(page.url()).pathname, '/assets', 'Enter opened an asset after Back');
  assert.ok(back.lastFiveVisible && returned.lastFiveVisible, 'expected rows 36–40 in view');
  for (const [actual, expected] of [[back, third.before], [forward, third.after], [returned, third.before]]) {
    assert.ok(actual.visible, JSON.stringify(actual));
    assert.ok(Math.abs(actual.scroll - expected.scroll) <= 1, JSON.stringify(actual));
  }
  // A cached page can restore the visible Next link and Enter can follow it.
  if (page.url() !== url) {
    assert.equal(returned.focus, 'next');
    await historyStep(page, 'goBack', 20, cached);
  }
  await page.keyboard.press('Tab');
  // Measure the painted focus indicator after the browser has scrolled it into view.
  await page.evaluate(() => new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve))));
  const tab = await position(page);
  console.log('Tab', JSON.stringify(tab));
  assert.ok(tab.visible, JSON.stringify(tab));
}

async function check(browser, width, forcedColors, { cached = false, javaScriptEnabled = true } = {}) {
  const page = await browser.newPage({
    viewport: { width, height: 840 }, forcedColors, reducedMotion: 'reduce',
    javaScriptEnabled, serviceWorkers: 'block',
  });
  const blocked = [];
  try {
    await page.context().route('**/*', route => {
      const request = route.request();
      const url = new URL(request.url());
      if (url.origin === origin && request.method() === 'GET' && /^\/assets(?:\/[^/]+)?$/.test(url.pathname)) {
        return route.continue();
      }
      blocked.push(url.pathname);
      return route.abort();
    });
    await page.addInitScript(() => addEventListener('pageshow', e => window.persisted = e.persisted));
    await page.goto(start);
    if (javaScriptEnabled) {
      await checkHistory(page, cached);
    } else {
      await turn(page, 'next');
    }
    await turn(page, 'prev');
    const row = page.locator('tbody a[id^=asset-link-]').nth(2);
    const id = await row.getAttribute('id');
    await row.focus();
    assert.equal((await position(page)).focus, id);
    await page.keyboard.press('Enter');
    await page.waitForURL(u => u.pathname === '/assets/' + id.slice('asset-link-'.length));
    await page.locator('a[href*="#asset-link-"]').press('Enter');
    await page.waitForURL(u => u.hash === '#' + id);
    assert.equal((await position(page)).focus, id);
    assert.deepEqual(blocked, []);
  } finally {
    await page.context().close();
  }
}

for (const engine of [webkit, firefox, chromium]) {
  const browser = await engine.launch();
  try {
    for (const width of [375, 1280]) {
      for (const colors of ['none', 'active']) {
        console.log(engine.name(), width, colors);
        try {
          await check(browser, width, colors);
        } catch (error) {
          failures.push([engine.name(), width, colors, error.stack]);
        }
      }
    }
    await check(browser, 375, 'none', { javaScriptEnabled: false });
  } finally {
    await browser.close();
  }
}

// Playwright normally disables BFCache. Opt in when full Chromium is installed.
if (process.env.DEVSECOPS_LEDGER_BFCACHE === '1') {
  const browser = await chromium.launch({ channel: 'chromium', ignoreDefaultArgs: ['--disable-back-forward-cache'] });
  try {
    await check(browser, 375, 'none', { cached: true });
  } finally {
    await browser.close();
  }
}
assert.deepEqual(failures, []);
