import assert from 'node:assert/strict';
import { chromium } from 'playwright';

const origin = process.argv[2];
const board = origin + '/findings/actions?source=dependabot&limit=10';
const focused = link => link.evaluate(a => a === document.activeElement);

async function check(browser, width, cached, mode = 'normal') {
  const js = mode !== 'disabled';
  const page = await browser.newPage({ viewport: { width, height: 800 }, javaScriptEnabled: js });
  const blocked = [];
  await page.route('**/*', route => {
    if (new URL(route.request().url()).origin === origin) return route.continue();
    blocked.push(route.request().url());
    return route.abort();
  });
  await page.addInitScript(mode => {
    if (mode === 'away') history.scrollRestoration = 'manual';
    addEventListener('pageshow', event => {
      window.persisted = event.persisted;
      if (performance.getEntriesByType('navigation')[0].type !== 'back_forward') return;
      if (mode === 'manual') document.querySelector('article:last-of-type summary').focus({ preventScroll: true });
    });
  }, mode);
  for (const url of [board, board + '&cve=CVE-2099-0001']) {
    for (const index of [4, 9]) {
      await page.goto(url);
      const row = page.locator('article.finding-target').nth(index);
      const detail = row.locator('.finding-jumps a').first();
      const destination = await detail.evaluate(a => a.href);
      assert.equal(await focused(detail), false);
      await row.locator('summary').focus();
      await page.keyboard.press('Tab');
      assert.ok(await focused(detail));
      const before = await page.evaluate(() => scrollY);
      await page.keyboard.press('Enter');
      await page.waitForURL(destination);
      await page.goBack({ waitUntil: cached ? 'commit' : 'load' });
      assert.equal(page.url(), url);
      if (js) {
        await page.waitForFunction(() => window.persisted !== undefined);
        assert.equal(await page.evaluate(() => window.persisted), cached);
        await page.evaluate(() => new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve))));
      }
      const after = await page.evaluate(() => scrollY);
      console.log(width, cached, mode, url, index, before, after);
      if (mode === 'away') {
        assert.equal(after, 0);
        assert.equal(await focused(detail), false);
        await page.keyboard.press('Enter');
        assert.equal(page.url(), url);
        continue;
      }
      assert.ok(Math.abs(after - before) <= 1);
      if (!js) continue;
      if (mode === 'manual') {
        assert.ok(await focused(page.locator('article:last-of-type summary').first()));
        continue;
      }
      assert.ok(await focused(detail), 'Back lost the detail link');
      await page.keyboard.press('Enter');
      await page.waitForURL(destination);
      await page.goBack({ waitUntil: cached ? 'commit' : 'load' });
      await page.waitForFunction(() => document.activeElement.matches('.finding-jumps a:first-child'));
      assert.ok(await focused(detail));
      await page.keyboard.press('Tab');
      assert.ok(await focused(row.locator('a[href$="#audit"]')));
      await page.keyboard.press('Shift+Tab');
      await page.keyboard.press('Shift+Tab');
      assert.ok(await focused(row.locator('summary')));
      await page.keyboard.press('Tab');
      await page.keyboard.press('Enter');
      await page.waitForURL(destination);
    }
  }
  assert.deepEqual(blocked, []);
  await page.context().close();
}

for (const cached of [false, true]) {
  if (cached && process.env.DEVSECOPS_BOARD_BFCACHE !== '1') continue;
  const browser = await chromium.launch(cached ? {
    channel: 'chromium', ignoreDefaultArgs: ['--disable-back-forward-cache'],
  } : {});
  try {
    for (const width of [320, 1440]) await check(browser, width, cached);
    if (!cached) {
      for (const mode of ['manual', 'away', 'disabled']) await check(browser, 390, false, mode);
    }
  } finally {
    await browser.close();
  }
}
