import assert from 'node:assert/strict';
import { chromium, firefox } from 'playwright';

const origin = process.argv[2];
const start = origin + '/security';
const selector = '.console-severe-item h3 a';
const active = page => page.evaluate(() => document.activeElement.href || document.activeElement.tagName);

async function open(page, index) {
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
  const before = await target.evaluate(a => [scrollY, a.getBoundingClientRect().top]);
  // A fractional overflow after Tab prevents focus restoration on history traversal.
  const bottom = await target.evaluate(a => a.getBoundingClientRect().bottom);
  assert.ok(before[1] >= 0 && bottom <= page.viewportSize().height,
    `Finding ${index + 1} after Tab: top=${before[1]}, bottom=${bottom}, height=${page.viewportSize().height}`);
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

async function check(page, index, cached, resizeTo) {
  const { href, before } = await open(page, index);
  if (resizeTo) await page.setViewportSize({ width: resizeTo, height: 844 });
  await back(page, cached);
  const after = await page.locator(selector).nth(index).evaluate(a => [scrollY, a.getBoundingClientRect().top]);
  console.log(index + 1, { before, after, cached });
  if (!resizeTo) assert.deepEqual(after, before);
  assert.equal(await active(page), href);
  assert.equal(await page.locator('.console-severe-item [data-snapshot]:visible').count(), cached ? 8 : 0);
  if (cached) {
    await page.waitForFunction(() => window.snapshotFrames?.length === 2);
    const frames = await page.evaluate(() => window.snapshotFrames);
    console.log('restored notice', frames);
    for (const { text, visible, clear, ring } of frames) {
      if (resizeTo) assert.ok(ring, JSON.stringify(frames));
      assert.match(text, /前回表示.*再読み込み/);
      assert.ok(visible && clear);
    }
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

async function resized(page, width, index, mode = '') {
  const { href } = await open(page, index);
  if (mode) await page.evaluate(mode => { sessionStorage.mode = mode; }, mode);
  await page.setViewportSize({ width: width === 390 ? 1440 : 390, height: 844 });
  await back(page, false);
  const button = page.getByRole('button', { name: '直前に開いた検出に戻る' });
  const target = page.locator(selector).and(page.locator('a[href="' + new URL(href).pathname + '"]'));
  const position = () => target.evaluate(a => {
    const { top, bottom } = a.getBoundingClientRect();
    return { top, bottom, y: scrollY, focused: a.matches(':focus-visible') };
  });
  try {
    if (mode === 'remove' || mode === 'exclude') {
      assert.equal(await button.count(), 0);
      assert.equal(await active(page), 'BODY');
      return;
    }
    const before = await position();
    console.log('resize', width, index + 1, mode, before);
    if (!mode && before.top >= 0 && before.bottom <= 844) {
      assert.equal(await active(page), href);
      assert.equal(await button.count(), 0);
      return;
    }
    assert.equal(await active(page), 'BODY');
    assert.ok(before.top >= 844 || before.bottom <= 0);
    if (mode === 'manual') {
      await page.mouse.wheel(0, 180);
      await page.waitForFunction(y => scrollY !== y, before.y);
      assert.equal(await active(page), 'BODY');
      assert.equal(await button.count(), 0);
      return;
    }
    if (mode === 'reorder') {
      await page.keyboard.press('Enter');
      assert.equal(page.url(), start);
      assert.equal(await active(page), 'BODY');
    }
    await page.keyboard.press('Tab');
    assert.ok(await button.evaluate(b => {
      const box = b.getBoundingClientRect();
      return b.matches(':focus-visible') && box.top >= 0 && box.bottom <= innerHeight &&
        box.left >= 0 && box.right <= innerWidth;
    }));
    assert.deepEqual(await position(), before);
    if (mode === 'skip') {
      await page.keyboard.press('Tab');
      assert.equal(await active(page), start + '#main-content');
      await page.keyboard.press('Enter');
      await page.waitForURL(start + '#main-content');
      return;
    }
    if (mode === 'replace') await target.evaluate(a => { a.href = '/findings/other'; });
    await page.keyboard.press('Enter');
    assert.equal(page.url(), start);
    assert.equal(await button.count(), 0);
    if (mode === 'replace') {
      assert.equal(await active(page), 'BODY');
      assert.equal(await page.evaluate(() => scrollY), before.y);
      return;
    }
    assert.equal(await active(page), href);
    const after = await position();
    assert.ok(after.focused && after.top >= 0 && after.bottom <= 844);
    await page.keyboard.press('Enter');
    await page.waitForURL(href);
  } finally {
    await page.setViewportSize({ width, height: 844 });
  }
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
    assert.equal(await page.locator('button.finding-skip').count(), 0);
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
  await page.addInitScript(() => {
    addEventListener('pageshow', e => {
      if (!e.isTrusted) return;
      window.shown = e.persisted;
      if (e.persisted && location.pathname === '/security') {
        window.snapshotFrames = [];
        const measure = () => {
          const link = document.activeElement;
          const box = link.getBoundingClientRect();
          const css = getComputedStyle(link);
          const edge = parseFloat(css.outlineWidth) + parseFloat(css.outlineOffset);
          const ring = link.matches(':focus-visible') && box.top >= edge && box.bottom <= innerHeight - edge &&
            box.left >= edge && box.right <= innerWidth - edge;
          const label = link.closest('article').querySelector('[data-snapshot]');
          const { left, right, top, bottom, width, height } = label.getBoundingClientRect();
          const visible = width > 0 && height > 0 && left >= 0 && top >= 0 && right <= innerWidth && bottom <= innerHeight;
          const clear = [left + 1, right - 1, left + width / 2].every(x =>
            label.contains(document.elementFromPoint(x, top + height / 2)));
          window.snapshotFrames.push({ text: label.textContent, top, bottom, visible, clear, ring });
        };
        requestAnimationFrame(measure);
        setTimeout(measure, 320);
      }
      const mode = sessionStorage.mode;
      if (!mode || location.pathname !== '/security') return;
      delete sessionStorage.mode;
      const rows = document.querySelectorAll('.console-severe-item');
      if (mode === 'remove') rows[7].remove();
      if (mode === 'exclude') rows[7].hidden = true;
      if (['reorder', 'replace', 'manual', 'skip'].includes(mode)) {
        // Keep the same ID offscreen even when the browser anchors to the old scroll position.
        rows[6].before(rows[7]);
        rows[7].style.transform = 'translateY(200vh)';
      }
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
      if (cached && width !== 320 && colorScheme === 'light') {
        for (const index of [3, 7]) {
          await check(page, index, true, width === 390 ? 1440 : 390);
          await page.setViewportSize({ width, height: 844 });
        }
      }
      if (!cached && width === 390) await guards(page);
      if (!cached) {
        for (const index of [3, 7]) await resized(page, width, index);
        if (width === 1440) {
          for (const mode of ['remove', 'exclude', 'reorder', 'replace', 'manual', 'skip']) {
            await resized(page, width, 7, mode);
          }
        }
      }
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
    for (const width of [320, 390, 1440]) {
      for (const theme of ['light', 'dark']) await run(browser, width, true, true, theme);
    }
  } finally {
    await browser.close();
  }
}
