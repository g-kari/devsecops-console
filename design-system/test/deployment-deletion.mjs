import assert from 'node:assert/strict';
import { chromium } from 'playwright';

const [origin, id, width, b] = process.argv.slice(2);
const detail = origin + '/findings/' + id;
const browser = await chromium.launch({ executablePath: process.env.CHROME_PATH });
try {
  const context = await browser.newContext({
    viewport: { width: Number(width), height: 800 }, serviceWorkers: 'block',
  });
  context.setDefaultTimeout(10000);
  const blocked = [];
  const posts = [];
  await context.route('**/*', route => {
    const request = route.request();
    if (new URL(request.url()).origin !== origin) {
      blocked.push(request.url());
      return route.abort();
    }
    if (request.method() === 'POST') {
      const data = new URLSearchParams(request.postData());
      posts.push([data.get('operation'), data.get('environment')]);
    }
    return route.continue();
  });

  const page = await context.newPage();
  await page.goto(detail);
  await page.locator('#deployment a.deployment-edit').click();
  const entry = tab => tab.locator('.deployment-entry').filter({ hasText: b });
  await entry(page).locator('[name=version]').fill('stale');
  const other = await context.newPage();
  await other.goto(page.url());
  await entry(other).locator('summary').click();
  await entry(other).locator('[value=delete]').click();
  await other.waitForURL(detail + '#deployment');
  await page.bringToFront();
  const conflict = page.waitForResponse(r => r.request().method() === 'POST');
  await entry(page).locator('.deployment-fields button').click();
  assert.equal((await conflict).status(), 409);
  await page.locator('[role=alert]:focus').waitFor();

  // Always press Enter, even if Tab accidentally landed on another environment.
  await page.keyboard.press('Tab');
  const target = await page.locator(':focus').innerText();
  const navigation = page.waitForResponse(r => r.request().isNavigationRequest());
  await page.keyboard.press('Enter');
  await navigation;
  assert.deepEqual(posts, [['delete', b], ['save', b]]);
  assert.equal(target, '変更せずに戻る');
  await page.waitForURL(detail + '#deployment');
  await page.locator('#deployment').waitFor();
  assert.deepEqual(blocked, []);
} finally {
  await browser.close();
}
