import assert from 'node:assert/strict';
import { firefox } from 'playwright';

const origin = process.argv[2];
assert.match(origin, /^http:\/\/127\.0\.0\.1:\d+$/);
const saved = origin + '/findings/saved';
const browser = await firefox.launch();
try {
  for (const width of [320, 1440]) {
    await checkPicker(width, 'success');
    await checkPicker(width, 'suffix');
    await checkPicker(width, 'retry');
    await checkPicker(width, 'manual');
  }
} finally {
  await browser.close();
}

async function checkPicker(width, scenario) {
  const page = await browser.newPage({
    viewport: { width, height: width === 320 ? 568 : 900 }, serviceWorkers: 'block',
  });
  try {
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
    const suffix = scenario === 'suffix';
    const first = suffix ? 'W'.repeat(59) + '甲' : 'first';
    const second = suffix ? 'W'.repeat(59) + '乙' : 'second';
    for (const [name, term] of [[first, 'browser'], [second, 'unmatched']]) {
      await query.fill(term);
      await page.locator('#saved-name').fill(name);
      await page.locator('#saved-save').click();
      await page.locator('#saved-picker option[value="' + name + '"]').waitFor({ state: 'attached' });
    }
    assert.equal(await picker.inputValue(), second);
    const results = saved + '/results';
    const setup = [[results, 'browser'], [results, 'unmatched']];
    assert.deepEqual(searches, setup);

    // Reach the picker through the real tab order, without opening its popup.
    await query.click();
    for (let i = 0; i < 3; i++) await page.keyboard.press('Shift+Tab');
    assert.equal(await focusID(), 'saved-picker');
    const catalog = saved + '/private';
    const requests = [];
    page.on('request', request => {
      if (request.url() === catalog) requests.push(request.method());
    });
    const back = page.getByRole('link', { name: '対応一覧に戻る', exact: true });
    // Let Firefox paint the disabled picker even on a fast loopback response.
    await page.route(catalog, async route => {
      await page.locator('#saved-picker:disabled').waitFor();
      await page.evaluate(() => new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve))));
      if (scenario === 'manual') {
        await page.keyboard.press('Shift+Tab');
        assert.ok(await back.evaluate(link => link === document.activeElement));
      }
      if (suffix || scenario === 'success') return route.continue();
      await route.fulfill({ status: 503 });
    }, { times: 1 });
    const check = page.waitForResponse(catalog);
    await page.keyboard.press('ArrowUp');
    if (!suffix && scenario !== 'success') {
      assert.equal((await check).status(), 503);
      await page.getByText('保存状況を確認できません。一覧を再取得してください。', { exact: true }).waitFor();
      assert.deepEqual(requests, ['GET']);
      assert.deepEqual(searches, setup);
      if (scenario === 'manual') {
        assert.ok(await back.evaluate(link => link === document.activeElement));
      } else {
        assert.equal(await focusID(), 'saved-refresh');
        const retry = page.waitForResponse(catalog);
        await page.keyboard.press('Enter');
        assert.equal((await retry).status(), 200);
        await page.getByText('本人用の検索は 1 件です。', { exact: true }).waitFor();
        assert.equal(await page.locator('#saved-catalog').isEnabled(), true);
        assert.deepEqual(requests, ['GET', 'GET']);
        assert.deepEqual(searches, setup);
      }
      console.log('PASS Firefox', width, scenario);
      return;
    }
    assert.equal((await check).status(), 200);
    // Wait for the restored term, not just the response headers.
    await page.waitForFunction(() => document.querySelector('#saved-q').value === 'browser');
    assert.equal(await picker.inputValue(), first);
    const restored = await focusID();
    await page.keyboard.press('Tab');
    assert.deepEqual([restored, await focusID()], ['saved-picker', 'saved-recall'], 'Tab at ' + width);
    if (suffix) {
      for (const reverse of [false, true]) {
        if (reverse) {
          await page.keyboard.press('Tab');
          await page.keyboard.press('Shift+Tab');
        }
        assert.equal(await focusID(), 'saved-recall');
        assert.equal(await page.getByRole('button', { name: '保存条件で再検索（' + first + '）', exact: true }).count(), 1);
        const label = page.locator('#saved-label');
        const text = await label.innerText();
        assert.ok(text.includes(first) && !text.includes('browser'));
        const clip = await label.boundingBox();
        assert.ok(clip.x >= 0 && clip.x + clip.width <= width && clip.y >= 0 &&
          clip.y + clip.height <= page.viewportSize().height);
        // Change just the last glyph. A clipped suffix would paint identical pixels.
        const original = await page.screenshot({ clip });
        await label.evaluate((el, value) => el.textContent = value, text.replace(first, second));
        const changed = await page.screenshot({ clip });
        await label.evaluate((el, value) => el.textContent = value, text);
        assert.ok(!original.equals(changed));
      }
    }
    assert.deepEqual(searches, setup);
    await page.keyboard.press('Enter');
    await page.locator('#saved-result .finding-item-main h3 a').waitFor();
    assert.deepEqual(searches, [...setup, [results, 'browser']]);
    if (suffix) {
      // Simulate manual scrolling while the preceding/following control is focused.
      async function checkDelete(from, key, action, label, name) {
        await page.locator('#saved-' + from).evaluate((el, block) => {
          el.focus();
          el.scrollIntoView({ block, behavior: 'instant' });
        }, key === 'Tab' ? 'end' : 'start');
        await page.keyboard.press(key);
        assert.equal(await focusID(), 'saved-' + action);
        const button = page.getByRole('button', { name, exact: true });
        const bounds = await button.boundingBox();
        const target = await page.locator('#saved-' + label).boundingBox();
        const height = page.viewportSize().height;
        assert.ok(target.y >= 0 && target.y + target.height <= height, action + ' target at ' + width);
        assert.ok(bounds.y >= 5 && bounds.y + bounds.height + 5 <= height, action + ' focus at ' + width);
      }
      await checkDelete('recall', 'Tab', 'clear', 'label', '保存条件を削除（' + first + '）');
      await page.locator('#saved-catalog').selectOption({ index: 1 });
      await page.locator('#saved-title').selectOption({ label: '担当確認' });
      await checkDelete('refresh', 'Shift+Tab', 'delete', 'catalog', '本人用の検索を削除（初動確認）');
      assert.deepEqual(searches, [...setup, [results, 'browser']]);
    }
    console.log('PASS Firefox', width + (suffix ? ' suffix' : ''));
  } finally {
    await page.close();
  }
}
