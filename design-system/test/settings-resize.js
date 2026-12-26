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
    const page = await browser.newPage({ viewport: { width: 390, height: 844 } });
    page.setDefaultTimeout(5000);
    await page.goto(new URL('iframe.html?id=members--directory&viewMode=story', server.resolvedUrls.local[0]).href);
    const search = page.getByRole('searchbox', { name: '設定を探す' });
    const toggle = page.locator('.settings-search button');
    const links = page.locator('#settings-links');
    // Wait for the story's own keyboard and reset checks to finish.
    await page.locator('[data-directory-ready]').waitFor();
    await search.press('Escape');
    async function resize(width, expanded) {
      await page.setViewportSize({ width, height: 844 });
      await links.waitFor({ state: expanded ? 'visible' : 'hidden' });
      assert.equal(await toggle.getAttribute('aria-expanded'), String(expanded));
      assert.equal(await toggle.isVisible(), width < 1040);
    }
    await resize(390, false);
    await resize(1440, true);
    assert.equal(await links.getByRole('link').count(), 4);
    const channel = page.getByRole('textbox', { name: 'チャンネルID' });
    await channel.fill('C123');
    await search.fill('slack');
    await resize(1039, true);
    assert.equal(await links.getByRole('link').count(), 1);
    await resize(1040, true);
    assert.equal(await search.inputValue(), 'slack');
    await search.press('Enter');
    await resize(768, false);
    assert.equal(await channel.inputValue(), 'C123');
    assert.equal(await search.inputValue(), '');
    assert.equal(await page.locator('#monitor-targets').isVisible(), false);
    await resize(390, false);
    await toggle.press('Enter');
    await links.waitFor({ state: 'visible' });
    assert.equal(await links.getByRole('link').count(), 4);
    console.log('Verified settings navigation across mobile and desktop widths');
  } finally {
    await browser.close();
  }
} finally {
  await server.close();
}
