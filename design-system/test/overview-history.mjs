import assert from 'node:assert/strict';
import { chromium, firefox } from 'playwright';
import { installSnapshotProbe, checkSnapshot } from './snapshot-notice.mjs';

const representative = process.env.DEVSECOPS_SNAPSHOT_CI === '1';
const origin = process.argv[2];
const start = origin + '/security';
const selector = '.console-severe-item h3 a';
const active = page => page.evaluate(() => document.activeElement.href || document.activeElement.tagName);

async function open(page, index, cached = false) {
  await page.goto(start);
  assert.equal(await active(page), 'BODY');
  const rows = page.locator(selector);
  assert.equal(await rows.count(), 8);
  const target = rows.nth(index);
  const href = await target.evaluate(a => a.href);
  await page.locator('.console-metric').last().focus();
  for (let i = 0; i < 20 && await active(page) !== href; i++) await page.keyboard.press('Tab');
  assert.equal(await active(page), href);
  // Chrome can focus the link before Tab finishes scrolling it into view.
  await (await target.elementHandle()).waitForElementState('stable');
  if (cached) await target.evaluate(a => window.armSnapshot(a));
  const before = await target.evaluate(a => [scrollY, a.getBoundingClientRect().top]);
  await page.keyboard.press('Enter');
  await page.waitForURL(href);
  return { href, before };
}

async function back(page, cached) {
  await page.goBack({ waitUntil: 'commit' });
  await page.waitForFunction(() => window.shown !== undefined);
  await page.evaluate(() => new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(() => resolve()))));
  assert.equal(await page.evaluate(() => window.shown), cached);
  assert.equal(page.url(), start);
}

async function check(page, index, cached) {
  const { href, before } = await open(page, index, cached);
  const gets = () => fetch(origin + '/gets').then(r => r.json());
  const n = cached && await gets();
  await back(page, cached);
  const after = await page.locator(selector).nth(index).evaluate(a => [scrollY, a.getBoundingClientRect().top]);
  console.log(index + 1, { before, after, cached });
  assert.deepEqual(after, before);
  assert.equal(await active(page), href);
  assert.equal(await page.locator('.console-severe-item [data-snapshot]:visible').count(), cached ? 8 : 0);
  if (cached) {
    await checkSnapshot(page, '前回表示・最新値は再読み込み');
    assert.ok(n > 0);
    assert.equal(await gets(), n);
    console.log('BFCache overview', page.viewportSize().width, index + 1);
    assert.match(await page.locator('#severe-heading').innerText(), /前回表示/);
    assert.match(await page.locator('main .finding-notice').first().innerText(), /最新.*再読み込み/);
    assert.equal(await page.locator(selector).nth(index).getAttribute('aria-describedby'), 'overview-snapshot');
  }
  const assets = page.locator('.console-severe-item a[href^="/assets/"]');
  for (const [key, offset, undo] of [['Tab', 0, 'Shift+Tab'], ['Shift+Tab', -1, 'Tab']]) {
    await page.keyboard.press(key);
    assert.equal(await active(page), await assets.nth(index + offset).evaluate(a => a.href));
    await page.keyboard.press(undo);
    assert.equal(await active(page), href);
  }
  await page.keyboard.press('Enter');
  await page.waitForURL(href);
}

async function guards(page) {
  for (const mode of ['remove', 'swap', 'offscreen', 'focus', 'wheel']) {
    const { href } = await open(page, 7);
    await page.evaluate(mode => { sessionStorage.mode = mode; }, mode);
    await back(page, false);
    const expected = mode === 'swap' ? href : mode === 'focus'
      ? await page.locator('.console-severe-item a[href^="/assets/"]').last().evaluate(a => a.href)
      : 'BODY';
    assert.equal(await active(page), expected, mode);
    if (expected === 'BODY') {
      await page.keyboard.press('Enter');
      assert.equal(page.url(), start);
    }
  }
  await page.reload();
  assert.equal(await active(page), 'BODY');
}

async function checkDensity(page) {
  await page.goto(start);
  const rows = page.locator('.console-severe-item');
  const heights = await rows.evaluateAll(items => items.map(item => item.getBoundingClientRect().height));
  assert.equal(heights.length, 8);
  assert.ok(heights.every(height => height <= 137), JSON.stringify(heights));
  assert.ok(await rows.nth(2).evaluate(row => row.getBoundingClientRect().bottom <= innerHeight));
  await page.keyboard.press('PageDown');
  await page.waitForFunction(() => document.querySelector('.console-severe-item:last-of-type')
    .getBoundingClientRect().bottom <= innerHeight);
}

async function run(browser, width, cached, javaScriptEnabled = true, colorScheme = 'light') {
  const page = await browser.newPage({ viewport: { width, height: 844 }, serviceWorkers: 'block', javaScriptEnabled, colorScheme });
  const blocked = [];
  await page.route('**/*', route => {
    const url = new URL(route.request().url());
    if (url.origin === origin && route.request().method() === 'GET') return route.continue();
    blocked.push(url.origin);
    return route.abort();
  });
  if (cached) await page.addInitScript(installSnapshotProbe, { selector: '[data-snapshot]', delay: 320 });
  await page.addInitScript(() => {
    addEventListener('pageshow', e => {
      if (!e.isTrusted) return;
      window.shown = e.persisted;
      const mode = sessionStorage.mode;
      if (!mode || location.pathname !== '/security') return;
      delete sessionStorage.mode;
      const rows = document.querySelectorAll('.console-severe-item');
      if (mode === 'remove') rows[7].remove();
      if (mode === 'swap') rows[6].before(rows[7]);
      if (mode === 'offscreen') rows[0].before(rows[7]);
      if (mode === 'focus') rows[7].querySelector('a[href^="/assets/"]').focus({ preventScroll: true });
      if (mode === 'wheel') window.dispatchEvent(new WheelEvent('wheel'));
    });
  });
  try {
    if (javaScriptEnabled) {
      if (!cached && width === 1440 && browser.browserType() === chromium) await checkDensity(page);
      for (const index of [3, 7]) await check(page, index, cached);
      if (!cached && width === 390) await guards(page);
    } else {
      await open(page, 7);
      await page.goBack();
      assert.equal(page.url(), start);
      assert.equal(await page.locator(selector).count(), 8);
    }
    assert.deepEqual(blocked, []);
  } finally {
    await page.close();
  }
}

for (const engine of [chromium, firefox]) {
  const browser = await engine.launch(engine === firefox ? {
    firefoxUserPrefs: { 'browser.sessionhistory.max_total_viewers': 0 },
  } : { executablePath: process.env.CHROME_PATH });
  try {
    for (const width of [390, 1440]) {
      console.log(engine.name(), width);
      await run(browser, width, false);
    }
    await run(browser, 390, false, false);
  } finally {
    await browser.close();
  }
}

if (process.env.DEVSECOPS_OVERVIEW_BFCACHE === '1') {
  const browser = await chromium.launch({ channel: 'chromium', executablePath: process.env.CHROME_PATH,
    ignoreDefaultArgs: ['--disable-back-forward-cache'] });
  try {
    for (const width of representative ? [320, 1440] : [320, 390, 1440]) {
      for (const theme of representative ? ['light'] : ['light', 'dark']) await run(browser, width, true, true, theme);
    }
  } finally {
    await browser.close();
  }
}
