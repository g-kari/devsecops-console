import assert from 'node:assert/strict';
import { chromium, firefox } from 'playwright';

const origin = process.argv[2];
const board = origin + '/findings/actions?source=dependabot&limit=10';
const focused = link => link.evaluate(a => a === document.activeElement);

async function check(browser, width, cached, mode = 'normal') {
  const js = mode !== 'disabled';
  const changed = mode === 'removed' || mode === 'reordered';
  const page = await browser.newPage({ viewport: { width, height: changed ? 3000 : 800 }, javaScriptEnabled: js });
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
      if (mode === 'removed' || mode === 'reordered') {
        const rows = document.querySelectorAll('article.finding-target');
        if (mode === 'removed') rows[4].remove();
        else rows[5].after(rows[4]);
      }
    });
  }, mode);
  for (const url of changed ? [board] : [board, board + '&cve=CVE-2099-0001']) {
    for (const index of changed ? [4] : [4, 9]) {
      await page.goto(url);
      const row = page.locator('article.finding-target').nth(index);
      const detail = row.locator('.finding-jumps a').first();
      const destination = await detail.evaluate(a => a.href);
      assert.equal(await focused(detail), false);
      await row.locator('summary').focus();
      await page.keyboard.press('Tab');
      assert.ok(await focused(detail));
      if (mode === 'pointer') await detail.scrollIntoViewIfNeeded();
      // Tab can focus an offscreen link before smooth scrolling starts.
      // Measure the position the user sees when the link has stopped moving.
      const link = await detail.elementHandle();
      await link.waitForElementState('stable');
      const miss = await link.evaluate(a => {
        const { x, y, width, height } = a.getBoundingClientRect();
        const hit = document.elementFromPoint(x + width / 2, y + height / 2);
        if (a.contains(hit)) return null;
        return {
          viewport: [innerWidth, innerHeight], rect: [x, y, width, height],
          scroll: [scrollX, scrollY], hit: hit !== null, fontsLoaded: document.fonts.status === 'loaded',
        };
      });
      const filtered = url !== board;
      if (miss) {
        const context = { engine: browser.browserType().name(), cached, mode, filtered, index, ...miss };
        assert.fail(`detail link must be visible before departure ${JSON.stringify(context)}`);
      }
      const before = await page.evaluate(() => scrollY);
      if (mode === 'pointer') await detail.click();
      else await page.keyboard.press('Enter');
      await page.waitForURL(destination);
      await page.goBack({ waitUntil: cached ? 'commit' : 'load' });
      assert.equal(page.url(), url);
      if (js) {
        await page.waitForFunction(() => window.persisted !== undefined);
        assert.equal(await page.evaluate(() => window.persisted), cached);
        await page.evaluate(() => new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve))));
      }
      const after = await page.evaluate(() => scrollY);
      console.log(browser.browserType().name(), width, cached, mode, filtered, index, before, after);
      if (mode === 'away') {
        assert.equal(after, 0);
        assert.equal(await focused(detail), false);
        await page.keyboard.press('Enter');
        assert.equal(page.url(), url);
        continue;
      }
      assert.ok(Math.abs(after - before) <= 1);
      if (!js) continue;
      if (changed) {
        assert.equal(await focused(detail), false, 'another finding took the original row position');
        if (mode === 'removed') {
          assert.equal(await page.locator('article.finding-target').count(), 9);
          assert.equal(await page.evaluate(() => document.activeElement.tagName), 'BODY');
        } else {
          assert.equal(await page.evaluate(() => document.activeElement.href), destination);
        }
        continue;
      }
      if (mode === 'pointer') {
        assert.equal(await focused(detail), false);
        continue;
      }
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

for (const [engine, cached] of [[firefox, false], [chromium, false], [chromium, true]]) {
  if (cached && process.env.DEVSECOPS_BOARD_BFCACHE !== '1') continue;
  const browser = await engine.launch(engine === firefox ? {
    firefoxUserPrefs: { 'browser.sessionhistory.max_total_viewers': 0 },
  } : cached ? {
    channel: 'chromium', ignoreDefaultArgs: ['--disable-back-forward-cache'],
  } : { executablePath: process.env.CHROME_PATH });
  try {
    for (const width of [320, 1440]) await check(browser, width, cached);
    if (!cached) {
      for (const mode of ['pointer', 'manual', 'away', 'disabled']) await check(browser, 390, false, mode);
      for (const mode of ['removed', 'reordered']) await check(browser, 1440, false, mode);
    }
  } finally {
    await browser.close();
  }
}
