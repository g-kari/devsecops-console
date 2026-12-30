import assert from 'node:assert/strict';
import { firefox } from 'playwright';

const origin = process.argv[2];
assert.match(origin, /^http:\/\/127\.0\.0\.1:\d+$/);
const saved = origin + '/findings/saved';
const browser = await firefox.launch();
try {
  for (const width of [320, 1440]) {
    const page = await browser.newPage({
      viewport: { width, height: width === 320 ? 568 : 900 }, serviceWorkers: 'block',
    });
    page.setDefaultTimeout(10000);
    const searches = [];
    await page.route('**/*', route => {
      const request = route.request();
      if (new URL(request.url()).origin !== origin) return route.abort();
      if (request.url().endsWith('/results')) {
        searches.push([request.url(), new URLSearchParams(request.headers()['x-finding-search']).get('q')]);
      }
      return route.continue();
    });
    await page.goto(saved);
    const query = page.locator('#saved-q');
    const picker = page.locator('#saved-picker');
    const focusID = () => page.evaluate(() => document.activeElement.id);
    for (const [name, term] of [['first', 'browser'], ['second', 'unmatched']]) {
      await query.fill(term);
      await page.locator('#saved-name').fill(name);
      await page.locator('#saved-save').click();
      await page.locator('#saved-picker option[value="' + name + '"]').waitFor({ state: 'attached' });
    }
    assert.equal(await picker.inputValue(), 'second');
    const results = saved + '/results';
    const setup = [[results, 'browser'], [results, 'unmatched']];
    assert.deepEqual(searches, setup);

    // Reach the picker through the real tab order, without opening its popup.
    await query.click();
    for (let i = 0; i < 3; i++) await page.keyboard.press('Shift+Tab');
    assert.equal(await focusID(), 'saved-picker');
    // Let Firefox paint the disabled picker even on a fast loopback response.
    await page.route(saved + '/private', async route => {
      await page.locator('#saved-picker:disabled').waitFor();
      await page.evaluate(() => new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve))));
      await route.continue();
    }, { times: 1 });
    const check = page.waitForResponse(saved + '/private');
    await page.keyboard.press('ArrowUp');
    assert.equal((await check).status(), 200);
    // Wait for the restored term, not just the response headers.
    await page.waitForFunction(() => document.querySelector('#saved-q').value === 'browser');
    assert.equal(await picker.inputValue(), 'first');
    const restored = await focusID();
    await page.keyboard.press('Tab');
    assert.deepEqual([restored, await focusID()], ['saved-picker', 'saved-recall'], 'Tab at ' + width);
    assert.deepEqual(searches, setup);
    await page.keyboard.press('Enter');
    await page.locator('#saved-result .finding-item-main h3 a').waitFor();
    assert.deepEqual(searches, [...setup, [results, 'browser']]);
    await page.close();
    console.log('PASS Firefox ' + width);
  }
} finally {
  await browser.close();
}
