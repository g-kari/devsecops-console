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
    page.setDefaultTimeout(5000);
    const url = new URL('iframe.html?id=findings--columns&viewMode=story', server.resolvedUrls.local[0]);
    await page.goto(url.href);
    await page.locator('[data-interaction-ready="findings--columns"]').waitFor();
    const back = page.locator('.fc-fact .fc-tools a');
    await back.click();
    const history = page.locator('#open-events');
    const timeline = page.locator('.investigation-timeline');
    for (const width of [320, 390, 768, 1440]) {
      await page.setViewportSize({ width, height: 844 });
      for (const theme of ['light', 'dark']) {
        await page.evaluate(theme => Object.assign(document.documentElement.dataset,
          { theme, size: 'large', density: 'compact' }), theme);
        await history.press('Enter');
        await timeline.locator('summary').first().press('Enter');
        const reference = timeline.locator('code').first();
        await reference.waitFor();
        await reference.evaluate(el => { el.textContent = 'demo-'.repeat(24); });
        await page.evaluate(() => document.fonts.ready.then(() => undefined));
        const overflow = await page.evaluate(() => [
          document.documentElement, ...document.querySelectorAll('.fc-pane, .investigation-rail, .investigation-timeline'),
        ].filter(el => el.clientWidth && el.scrollWidth > el.clientWidth + 1).map(el => el.className));
        assert.deepEqual(overflow, [], theme + ' ' + width);
        await back.press('Enter');
        assert.ok(await history.evaluate(el => document.activeElement === el));
      }
    }
    console.log('Verified timeline references and keyboard return at four widths in both themes');
  } finally {
    await browser.close();
  }
} finally {
  await server.close();
}
