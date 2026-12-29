import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { chromium } from 'playwright';

const pages = JSON.parse(readFileSync(0, 'utf8'));
const browser = await chromium.launch({ executablePath: process.env.CHROME_PATH });
const failures = [];
try {
  const page = await browser.newPage({ javaScriptEnabled: false, serviceWorkers: 'block' });
  await page.route('**/*', route => route.abort());
  for (const width of [320, 390, 768, 1440]) {
    const height = width === 320 ? 640 : 844;
    await page.setViewportSize({ width, height });
    for (const colorScheme of ['light', 'dark']) {
      await page.emulateMedia({ colorScheme });
      for (const [account, html] of Object.entries(pages)) {
        await page.setContent(html);
        const name = page.locator('tbody a').first();
        const count = page.locator('tbody a').last();
        const nameBox = await name.boundingBox();
        const box = await count.boundingBox();
        const top = nameBox.y;
        for (const bounds of [nameBox, box]) {
          assert(bounds.width > 0 && bounds.height > 0 && bounds.x >= 0 && bounds.x + bounds.width <= width);
        }
        assert(top + nameBox.height <= height);
        assert.match(await name.getAttribute('href'), /^\/assets\//);
        assert.match(await count.getAttribute('href'), /^\/findings\?asset_id=/);
        const bottom = box.y + box.height;
        console.log(width, colorScheme, account.slice(0, 3), Buffer.byteLength(account), top, bottom);
        const scope = page.locator('tbody td').nth(1);
        assert((await scope.innerText()).includes(account));
        assert(await scope.evaluate(el => el.scrollWidth <= el.clientWidth && el.scrollHeight <= el.clientHeight));
        for (const link of [name, count]) {
          assert((await link.textContent()).includes(account));
        }
        if (top < 0 || bottom > height || !(await page.evaluate(() =>
          scrollY === 0 && document.documentElement.scrollWidth <= innerWidth))) {
          failures.push({ width, colorScheme, length: account.length, top, bottom });
        }
        const summary = page.locator('.asset-options summary');
        assert.match(await summary.innerText(), /6 件適用中/);
        await summary.press('Enter');
        const applied = page.locator('.asset-applied');
        assert((await applied.innerText()).includes('Account＝' + account));
        assert(await applied.evaluate(el => el.scrollWidth <= el.clientWidth && el.scrollHeight <= el.clientHeight));
        const field = page.locator('#asset-account');
        assert.equal(await field.inputValue(), account);
        await field.fill('replacement');
        assert.equal(await field.inputValue(), 'replacement');
        await page.evaluate(() => scrollTo(0, 0));
      }
    }
  }
  assert.deepEqual(failures, []);
} finally {
  await browser.close();
}
