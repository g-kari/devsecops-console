import assert from 'node:assert/strict';
import { chromium } from 'playwright';

const [origin, second, third, mode = 'history'] = process.argv.slice(2);
assert(mode === 'history' || mode === 'spacing', 'unknown asset browser test mode');
const browser = await chromium.launch({
  executablePath: process.env.CHROME_PATH,
  ignoreDefaultArgs: ['--disable-back-forward-cache'],
});

async function check(viewport, forcedColors) {
  const page = await browser.newPage({ viewport, forcedColors, serviceWorkers: 'block' });
  page.setDefaultTimeout(5000);
  await page.route('**/*', route => route.request().url().startsWith(origin + '/') ? route.continue() : route.abort());
  const enter = async () => {
    await Promise.all([page.waitForNavigation(), page.keyboard.press('Enter')]);
  };
  const settle = () => page.evaluate(() => new Promise(resolve =>
    requestAnimationFrame(() => requestAnimationFrame(() => resolve()))));
  const first = page.locator('#asset-finding-first');
  const checkFirst = async id => {
    await settle();
    assert.equal(await first.getAttribute('href'), '/findings/' + id);
    assert(await first.evaluate(a => {
      const r = a.getBoundingClientRect();
      return a === document.activeElement && a.matches(':focus-visible') &&
        r.top >= 0 && r.bottom <= innerHeight && a.contains(document.elementFromPoint(r.x + r.width/2, r.y + r.height/2));
    }), 'first finding must be focused and visible');
  };
  const next = page.locator('a[rel=next]');
  await page.goto(origin + '/assets?limit=2&offset=2&provider=github&q=example&source=dependabot');
  const row = page.locator('a[id^=asset-link]').first();
  assert.match(await row.innerText(), /example\/ccc/);
  const ledger = page.url();
  const rowID = await row.getAttribute('id');
  await row.focus();
  await enter();
  await page.goto(page.url() + '&limit=20&offset=0&severity=high&source_status=active&cve=CVE-2099-0001&q=synthetic');
  assert.equal(await next.getAttribute('aria-label'), '次へ、21件目から40件目');
  if (viewport.width === 360) {
    const rows = await page.locator('.finding-item').evaluateAll(items => items.map(item => {
      const row = item.getBoundingClientRect();
      const parts = [...item.children].map(el => el.getBoundingClientRect());
      return {
        visible: row.width > 0 && row.height > 0 && parts.length >= 4 &&
          parts.every(part => part.width > 0 && part.height > 0),
        ordered: parts.every((part, i) => part.left >= row.left && part.right <= row.right &&
          (!i || part.top >= parts[i - 1].bottom)),
        spacing: row.height - parts.reduce((sum, part) => sum + part.height, 0),
      };
    }));
    assert.equal(rows.length, 20);
    // Measure only gaps and padding so wrapping and local font metrics can vary.
    for (const [i, row] of rows.entries()) {
      if (mode === 'spacing') {
        assert(row.visible, `finding ${i + 1} and its sections must be visible`);
        assert(Number.isFinite(row.spacing) && row.spacing >= -0.5,
          `finding ${i + 1} has invalid vertical spacing`);
      }
      assert(row.ordered, `finding ${i + 1} must fit in reading order`);
      assert(row.spacing <= 24, `finding ${i + 1} has ${row.spacing}px of vertical spacing`);
    }
    if (mode === 'spacing') {
      console.log('asset spacing', viewport.width, forcedColors, rows.length,
        'maximum vertical spacing', Math.max(...rows.map(row => row.spacing)));
      await page.close();
      return;
    }
  }
  await next.focus();
  await enter();
  await checkFirst(second);
  for (let i = 0; i < 200 && !await next.evaluate(a => a === document.activeElement); i++) {
    await page.keyboard.press('Tab');
  }
  assert(await next.evaluate(a => a === document.activeElement));
  const bottom = await page.evaluate(() => scrollY);
  const middle = page.url();
  await enter();
  await checkFirst(third);
  const top = await page.evaluate(() => scrollY);
  await page.goBack();
  await settle();
  assert.equal(page.url(), middle);
  assert.equal(await page.evaluate(() => scrollY), bottom);
  const focus = await page.evaluate(() => {
    const a = document.activeElement;
    const r = a.getBoundingClientRect();
    return { tag: a.tagName, y: r.top, visible: r.top >= 0 && r.bottom <= innerHeight };
  });
  console.log(viewport.width, forcedColors, bottom, focus);
  if (focus.tag === 'A') await enter();
  else await page.keyboard.press('Enter');
  await settle();
  assert.equal(page.url(), middle, 'Enter must not open an offscreen finding');
  assert(focus.tag === 'BODY' || focus.visible);
  await page.goForward();
  await settle();
  assert.equal(await page.evaluate(() => scrollY), top);
  assert.equal(await page.evaluate(() => document.activeElement.tagName), 'BODY');
  await page.keyboard.press('Enter');
  await settle();
  assert.equal(new URL(page.url()).searchParams.get('offset'), '40');
  await page.locator('a[rel=prev]').focus();
  await enter();
  await checkFirst(second);
  await next.focus();
  await enter();
  await checkFirst(third);
  await enter();
  assert.equal(new URL(page.url()).pathname, '/findings/' + third);
  await page.goBack();
  await settle();
  const previous = page.locator('a[rel=prev]');
  assert.equal(await previous.getAttribute('aria-label'), '前へ、21件目から40件目');
  await previous.focus();
  await enter();
  assert.equal(page.url(), middle);
  await checkFirst(second);
  await page.locator('.finding-topline a').first().focus();
  await enter();
  await settle();
  assert.equal(page.url().split('#')[0], ledger);
  assert.equal(await page.evaluate(() => document.activeElement.id), rowID);
  await page.close();
}

try {
  const viewports = [{ width: 360, height: 640 }];
  if (mode === 'history') viewports.push({ width: 1440, height: 900 });
  for (const viewport of viewports) {
    for (const colors of ['none', 'active']) await check(viewport, colors);
  }
} finally {
  await browser.close();
}
