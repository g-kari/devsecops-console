import assert from 'node:assert/strict';
import { chromium } from 'playwright';

const labels = ['Active Findings', 'Critical / Active', 'High / Active', '保存済み Assets'];
const paths = ['/findings?source_status=active', '/findings?severity=critical&source_status=active',
  '/findings?severity=high&source_status=active', '/assets'];

async function check(page, origin, state, id, width, colorScheme) {
  await page.setViewportSize({ width, height: 844 });
  await page.emulateMedia({ colorScheme });
  await page.goto(origin + '/security');
  const target = page.locator(id ? '.console-severe-item h3 a' : '.finding-empty h3').first();
  const box = await target.boundingBox();
  console.log(state, width, colorScheme, box.y, box.y + box.height);
  assert.ok(box.y >= 0 && box.y + box.height <= 844, 'first finding or empty message below fold');
  const error = page.locator('main .msg-error[role=status]');
  assert.equal(await error.count(), state === 'partial' ? 1 : 0);
  if (state === 'partial') {
    const warning = await error.boundingBox();
    assert.ok(warning.y + warning.height <= 844);
    assert.match(await error.innerText(), /収集記録/);
  }
  const metrics = page.locator('.console-metrics');
  assert.deepEqual(await metrics.locator('strong').allTextContents(), id ? ['1', '0', '1', '1'] : ['0', '0', '0', '0']);
  assert.match(await page.locator('main .finding-notice').first().innerText(), /監視対象外の Dependabot/);
  const links = metrics.getByRole('link');
  if (width === 1440) assert.equal(await links.evaluateAll(nodes => new Set(nodes.map(n => n.offsetTop)).size), 1);
  await page.locator('.overview-page-heading a').last().focus();
  for (const [index, path] of paths.entries()) {
    const link = links.nth(index);
    await page.keyboard.press('Tab');
    assert.equal(await link.evaluate(a => a === document.activeElement), true);
    assert.equal(await link.getAttribute('href'), path);
    assert.equal(await metrics.getByRole('link', { name: new RegExp(labels[index]) }).count(), 1);
    assert.ok(await link.evaluate(a => {
      const style = getComputedStyle(a);
      const ring = parseFloat(style.outlineWidth) + parseFloat(style.outlineOffset);
      const box = a.getBoundingClientRect();
      return a.matches(':focus-visible') && parseFloat(style.outlineWidth) >= 3 &&
        box.left >= ring && box.right + ring <= innerWidth &&
        box.top >= ring && box.bottom + ring <= innerHeight;
    }));
  }
  await page.keyboard.press('Shift+Tab');
  assert.ok(await links.nth(2).evaluate(a => a === document.activeElement));
  if (id) {
    assert.equal(await page.getByRole('link', { name: /synthetic-package.*アラート 1.*service/ }).count(), 1);
    await page.keyboard.press('Tab');
    await page.keyboard.press('Tab');
    assert.ok(await target.evaluate(a => a === document.activeElement &&
      a.matches(':focus-visible') && parseFloat(getComputedStyle(a).outlineWidth) >= 3));
  }
  for (const [i, path] of (id ? [...paths, '/findings/' + id] : paths).entries()) {
    const link = i === paths.length ? target : links.nth(i);
    await link.press('Enter');
    await page.waitForURL(origin + path);
    await page.goBack();
  }
  for (const enlarged of [false, true]) {
    if (enlarged) await page.evaluate(() => {
      document.documentElement.dataset.size = 'large';
      document.documentElement.dataset.density = 'compact';
      document.querySelectorAll('.console-metric strong').forEach(n => n.textContent = '1234567890123456789');
      const subject = document.querySelector('.console-severe-item h3 a');
      if (subject) subject.textContent = '長い名前' + 'x'.repeat(100);
    });
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth &&
      [...document.querySelectorAll('.console-metric, .console-severe-item')].every(n => n.scrollWidth <= n.clientWidth)));
  }
}

const browser = await chromium.launch({ executablePath: process.env.CHROME_PATH });
try {
  for (let i = 2; i < process.argv.length; i += 3) {
    const [state, origin, id] = process.argv.slice(i, i + 3);
    const page = await browser.newPage({ serviceWorkers: 'block' });
    await page.route('**/*', r => new URL(r.request().url()).origin === origin ? r.continue() : r.abort());
    for (const width of [390, 320, 768, 1440]) {
      for (const theme of ['light', 'dark']) await check(page, origin, state, id, width, theme);
    }
    await page.close();
  }
} finally {
  await browser.close();
}
