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
      'findings--deployment-entry', 'members--approvers', 'members--directory']) {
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
    console.log('Verified manual previews and explicit interactions for six stories');
  } finally {
    await browser.close();
  }
} finally {
  await server.close();
}
