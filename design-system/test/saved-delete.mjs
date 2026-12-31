import assert from 'node:assert/strict';
import { chromium } from 'playwright';

const [origin, theme] = process.argv.slice(2);
assert.match(origin, /^http:\/\/127\.0\.0\.1:\d+$/);
assert.ok(process.env.CHROME_PATH);
const saved = origin + '/findings/saved';
const list = saved + '/private';
const write = origin + '/settings/finding-searches';
const browser = await chromium.launch({ executablePath: process.env.CHROME_PATH });
try {
  const page = await browser.newPage({ viewport: { width: 320, height: 568 }, serviceWorkers: 'block' });
  page.setDefaultTimeout(10000);
  const posts = [];
  await page.route('**/*', async route => {
    const request = route.request();
    if (new URL(request.url()).origin !== origin) return route.abort();
    if (request.method() === 'POST') {
      posts.push(request);
      // Let Chrome start scrolling to the pending status before the reply.
      await page.waitForTimeout(140);
    }
    return route.continue();
  });
  const initial = page.waitForResponse(list);
  await page.goto(saved);
  const before = (await (await initial).json()).items;
  assert.equal(before.length, 2);
  await page.evaluate(theme => document.documentElement.dataset.theme = theme, theme);
  const catalog = page.locator('#saved-catalog');
  await catalog.selectOption(before[0].id);
  assert.ok(await page.locator('#saved-picker').isDisabled());
  await page.evaluate(() => {
    const access = document.querySelector('#saved-access');
    const catalog = document.querySelector('#saved-catalog');
    window.measure = () => {
      const box = catalog.getBoundingClientRect();
      const note = access.getBoundingClientRect();
      const style = getComputedStyle(catalog);
      return [document.activeElement.id, box.top, box.bottom, note.top, note.bottom, style.outlineWidth, style.outlineOffset];
    };
    new MutationObserver(() => {
      if (access.textContent === '本人用の検索を削除しました。') window.immediate = window.measure();
    }).observe(access, { childList: true });
  });
  const updated = page.waitForResponse(list);
  await page.locator('#saved-delete').click();
  const after = (await (await updated).json()).items;
  await page.waitForFunction(() => !!window.immediate);
  const samples = await page.evaluate(async () => {
    const delay = ms => new Promise(resolve => setTimeout(resolve, ms));
    await delay(350);
    const mid = window.measure();
    await delay(650);
    return [window.immediate, mid, window.measure()];
  });
  assert.equal(posts.length, 1);
  assert.equal(posts[0].url(), write);
  const body = new URLSearchParams(posts[0].postData());
  assert.equal(body.get('action'), 'delete');
  assert.equal(body.get('id'), before[0].id);
  assert.equal(body.get('revision'), String(before[0].revision));
  assert.deepEqual(after, before.slice(1));
  assert.equal(await catalog.locator('option').nth(1).getAttribute('value'), after[0].id);
  for (const [id, top, bottom, start, end, ring, offset] of samples) {
    assert.equal(id, 'saved-catalog');
    assert.deepEqual([ring, offset], ['3px', '2px']);
    assert.ok(top >= 5 && bottom + 5 <= 568 && start >= 0 && end <= 568, JSON.stringify(samples));
  }
  await page.keyboard.press('Tab');
  assert.equal(await page.evaluate(() => document.activeElement.id), 'saved-title');
  console.log('PASS Chrome delete ' + theme);
} finally {
  await browser.close();
}
