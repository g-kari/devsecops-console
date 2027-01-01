import assert from 'node:assert/strict';
import { chromium, firefox } from 'playwright';

const [origin, engine] = process.argv.slice(2);
const browser = engine === 'chromium' ? await chromium.launch({ executablePath: process.env.CHROME_PATH }) : await firefox.launch();
try {
  const page = await browser.newPage({ serviceWorkers: 'block' });
  page.setDefaultTimeout(5000);
  const blocked = [], posts = [];
  await page.route('**/*', route => {
    const request = route.request();
    const url = new URL(request.url());
    if (url.origin !== origin) {
      blocked.push(url.origin);
      return route.abort();
    }
    if (request.method() === 'POST') posts.push(url.pathname);
    return route.continue();
  });
  const press = key => page.keyboard.press(key);
  const search = page.locator('#filter-feeds');
  const rows = page.locator('#list-feeds .settings-entry');
  const target = rows.nth(2);
  const remove = page.getByRole('button', { name: '登録解除（配信元3「Shared」）', exact: true });
  const url = suffix => 'https://example.invalid/feeds/identical-prefix/' + suffix;
  await page.goto(origin + '/settings#rss-feeds');

  function measure() {
    const button = document.activeElement;
    if (!button.matches('form[action="/settings/rss/2/delete"] button:focus-visible')) return 'wrong focus';
    const style = getComputedStyle(button);
    const ring = parseFloat(style.outlineWidth) + parseFloat(style.outlineOffset);
    const rect = button.getBoundingClientRect();
    const space = Math.min(rect.top, innerHeight - rect.bottom, rect.left, innerWidth - rect.right);
    if (style.outlineStyle !== 'solid' || ring < 5 || space < ring) return { space, ring };
    const row = button.closest('li');
    function visible(node, text) {
      const start = node.data.lastIndexOf(text);
      if (start < 0) return false;
      const range = document.createRange();
      range.setStart(node, start);
      range.setEnd(node, start + text.length);
      const r = range.getBoundingClientRect();
      return r.width > 0 && r.height > 0 && r.top >= 0 && r.bottom <= innerHeight && r.left >= 0 && r.right <= innerWidth &&
        document.elementFromPoint(r.x + r.width / 2, r.y + r.height / 2) === node.parentElement;
    }
    if (!visible(button.firstChild, '登録解除')) return 'missing action';
    if (!visible(row.querySelector('div').firstChild, '配信元3') &&
        !visible(row.querySelector('a').firstChild, '/c')) return 'missing identity';
    return 'visible';
  }

  // Firefox can paint the outline one pixel below its CSS bounds. Sample the
  // actual viewport, without a locator screenshot that could scroll the button.
  async function checkOutlinePixels(label) {
    const png = await page.screenshot({ scale: 'css' });
    const counts = await page.evaluate(async data => {
      const bytes = Uint8Array.from(atob(data), c => c.charCodeAt(0));
      const image = await createImageBitmap(new Blob([bytes], { type: 'image/png' }));
      const button = document.activeElement;
      const rect = button.getBoundingClientRect();
      const canvas = document.createElement('canvas');
      canvas.width = 1;
      canvas.height = image.height;
      const ctx = canvas.getContext('2d');
      ctx.drawImage(image, -Math.floor(rect.left + rect.width / 2), 0);
      image.close();
      const pixels = ctx.getImageData(0, 0, 1, canvas.height).data;
      ctx.fillStyle = getComputedStyle(button).outlineColor;
      ctx.fillRect(0, 0, 1, 1);
      const color = ctx.getImageData(0, 0, 1, 1).data;
      function count(start, end) {
        let matches = 0;
        for (let y = Math.max(0, start); y < Math.min(canvas.height, end); y++) {
          if (color.every((value, i) => pixels[4 * y + i] === value)) matches++;
        }
        return matches;
      }
      const top = Math.round(rect.top), bottom = Math.round(rect.bottom);
      return [count(top - 6, top), count(bottom, bottom + 6)];
    }, png.toString('base64'));
    assert.deepEqual(counts, [3, 3], label + ' painted top and bottom outline pixels');
  }

  for (const width of [1440, 640, 320]) {
    for (const height of [150, 160, 800]) {
      await page.setViewportSize({ width, height });
      for (const theme of ['light', 'dark']) {
        await page.evaluate(value => document.documentElement.dataset.theme = value, theme);
        await search.focus();
        // Traverse two complete rows, then the URL and toggle of the third.
        for (let i = 0; i < 10; i++) await press('Tab');
        assert.equal(await target.locator('form[action$="/toggle"] button:focus').count(), 1);
        for (const key of ['Tab', 'Shift+Tab']) {
          if (key === 'Shift+Tab') {
            await press('Tab');
            assert.equal(await target.locator('summary:focus').count(), 1);
          }
          await press(key);
          const label = [engine, width, height, theme, key].join(' ');
          const immediate = await page.evaluate(measure);
          await page.waitForTimeout(200);
          const settled = await page.evaluate(measure);
          assert.deepEqual({ immediate, settled }, { immediate: 'visible', settled: 'visible' }, label);
          // A pending scroll must not carry the button away after the 200 ms check.
          const stationary = await page.evaluate(async () => {
            const top = scrollY;
            for (let i = 0; i < 3; i++) {
              await new Promise(requestAnimationFrame);
              if (scrollY !== top) return false;
            }
            return true;
          });
          assert.ok(stationary, label);
          assert.equal(await page.evaluate(measure), 'visible', label);
          assert.equal(await remove.and(page.locator(':focus')).count(), 1, label);
          if (height <= 160) await checkOutlinePixels(label);
        }
      }
    }
  }

  // After focus settles, the user must still be able to scroll away.
  const before = await page.evaluate(() => scrollY);
  await page.mouse.wheel(0, 80);
  await page.waitForFunction(y => scrollY > y, before);
  await page.waitForTimeout(200);
  assert.ok(await page.evaluate(() => scrollY) > before);

  await rows.first().locator('summary').press('Enter');
  const draft = rows.first().locator('[name=name]');
  await draft.fill('unfinished');
  await search.fill(url('c'));
  assert.deepEqual(await rows.locator('a:visible').allTextContents(), [url('c')]);
  const dialog = page.waitForEvent('dialog');
  await page.evaluate(() => setTimeout(() => location.reload(), 0));
  const warning = await dialog;
  assert.equal(warning.type(), 'beforeunload');
  await warning.dismiss();
  assert.equal(await draft.inputValue(), 'unfinished');
  assert.equal(await search.inputValue(), url('c'));
  await search.fill('');
  await rows.first().locator('[type=reset]').press('Enter');
  await search.fill(url('c'));
  for (let i = 0; i < 3; i++) await press('Tab');
  assert.equal(await remove.and(page.locator(':focus')).count(), 1);
  assert.deepEqual(posts, []);
  assert.equal(await page.evaluate(measure), 'visible');
  await press('Enter');
  const result = page.locator('#list-feeds > [role=status]:focus');
  await result.waitFor();
  assert.match(await result.innerText(), /^解除前の配信元3の登録を解除しました/);
  assert.deepEqual(await rows.locator('a').allTextContents(), [...'abdef'].map(url));
  await press('Shift+Tab');
  await press('Enter');
  assert.equal(await page.locator('#filter-feeds:focus').count(), 1);
  await page.keyboard.type(url('d'));
  assert.deepEqual(await rows.locator('a:visible').allTextContents(), [url('d')]);
  assert.deepEqual(posts, ['/settings/rss/2/delete']);
  assert.deepEqual(blocked, []);
  console.log('RSS delete focus passed ' + engine);
} finally {
  await browser.close();
}
