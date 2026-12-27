import assert from 'node:assert/strict';
import { chromium } from 'playwright';
import { preview } from 'vite';

const server = await preview({
  configFile: false,
  build: { outDir: 'storybook-static' },
  preview: { host: '127.0.0.1', port: 0, open: false },
});
try {
  const browser = await chromium.launch({ executablePath: process.env.CHROME_PATH });
  try {
    const page = await browser.newPage();
    page.setDefaultTimeout(10000);
    await page.addInitScript(() => {
      window.previewEvents = [];
      for (const type of ['click', 'keydown', 'input', 'change', 'focusin']) {
        document.addEventListener(type, event => {
          if (event.target.closest?.('#storybook-root')) window.previewEvents.push(type);
        }, true);
      }
    });
    for (const id of ['controls--keyboard', 'findings--queue', 'findings--columns',
      'findings--deployment-entry', 'findings--deployment-links', 'members--approvers', 'members--directory']) {
      const url = new URL('iframe.html?id=' + id + '&viewMode=story', server.resolvedUrls.local[0]);
      for (const automated of [false, true]) {
        if (automated) url.searchParams.set('runInteractions', '1');
        await page.goto(url.href);
        await page.locator('[data-interaction-ready="' + id + '"]').waitFor();
        const events = await page.evaluate(() => window.previewEvents);
        if (automated) assert.ok(events.length > 0, id);
        else assert.deepEqual(events, [], id);
      }
    }
    for (const width of [320, 390, 768, 1440]) {
      await page.setViewportSize({ width, height: 720 });
      for (const theme of ['light', 'dark']) {
        const url = new URL('iframe.html?id=findings--deployment-links&viewMode=story', server.resolvedUrls.local[0]);
        url.searchParams.set('globals', 'theme:' + theme);
        await page.goto(url.href);
        await page.locator('[data-interaction-ready="findings--deployment-links"]').waitFor();
        assert.equal(await page.locator('html').getAttribute('data-theme'), theme);
        const links = page.locator('.deployment-edit');
        assert.equal(await links.count(), 12);
        for (const [i, link] of (await links.all()).entries()) {
          const label = ['＋ 環境を入力', '配備情報を入力', '編集・追加'][Math.floor(i / 4)];
          assert.equal(await link.locator('.deployment-label').innerText(), label);
          assert.ok(await link.locator('.assistive').evaluateAll(nodes =>
            nodes.every(node => node.getBoundingClientRect().width <= 1)));
          const article = page.getByRole('article').nth(i);
          const asset = ['demo/worker', 'demo/worker', 'demo/legacy', 'demo/checkout'][i % 4];
          const suffix = [' 種別 filesystem', ' 種別 container_image', '', ''][i % 4];
          const name = label.replace('＋ ', '') + ' ' + asset + ' quartz CVE-2099-0001' + suffix;
          assert.equal(await article.getByRole('link', { name, exact: true }).count(), 1);
          await article.getByRole('link', { name: asset + suffix, exact: true }).focus();
          await page.keyboard.press('Tab');
          assert.ok(await link.evaluate(node => {
            const box = node.getBoundingClientRect();
            return node.matches(':focus-visible') && box.left >= 0 && box.right <= innerWidth &&
              box.top >= 0 && box.bottom <= innerHeight;
          }), [width, theme, i].join(' '));
        }
        const first = links.first();
        await first.press('Enter');
        await page.keyboard.press('Tab');
        const environment = page.getByLabel('環境名（必須）');
        assert.ok(await environment.evaluate(node => node === document.activeElement));
        await environment.fill('検証用');
        await page.getByRole('button', { name: '保存して戻る' }).click();
        assert.ok(await first.evaluate(node => node === document.activeElement));
        assert.equal(await first.locator('.deployment-label').innerText(), '編集・追加');
        await first.press('Enter');
        assert.equal(await environment.inputValue(), '検証用');
        await environment.fill('入力中');
        await page.keyboard.press('Tab');
        await page.keyboard.press('Shift+Tab');
        assert.equal(await environment.inputValue(), '入力中');
        assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
      }
    }
    console.log('Verified manual previews and explicit interactions for seven stories');
  } finally {
    await browser.close();
  }
} finally {
  await server.close();
}
