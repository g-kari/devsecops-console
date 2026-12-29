import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { chromium } from 'playwright';

const template = readFileSync(new URL('../../internal/web/templates/settings.html', import.meta.url), 'utf8');
const feedback = template.match(/<script[^>]*id="settings-feedback-js">[\s\S]*?<\/script>/)[0];
const body = `<form class="appearance-form"><input name="csrf_token"></form>
  <span id="display-status"></span><span id="general-status"></span><span id="notice-example"></span>
  <form class="settings-general" method="post" action="/settings">
    <select name="notify_min_severity"><option>low</option><option selected>high</option></select>
    <input name="notification_interval" value="5m"><button>Save</button>
  </form>
  <form method="post" action="/settings/targets/add">
    <input id="target-owner" name="owner"><input id="target-repo" name="repo"><button>Add</button>
  </form><a href="/logs">Logs</a>${feedback}`;

const browser = await chromium.launch({ executablePath: process.env.CHROME_PATH });
try {
  const page = await browser.newPage();
  page.setDefaultTimeout(5000);
  const posts = [], prompts = [];
  await page.route('**/*', route => {
    const req = route.request();
    const path = new URL(req.url()).pathname;
    if (req.method() === 'POST') posts.push(path);
    return route.fulfill({ contentType: 'text/html; charset=utf-8', body: path === '/logs' ? 'Logs' : body });
  });
  await page.addInitScript(() => addEventListener('pageshow', e => { window.persisted = e.persisted; }));
  page.on('dialog', async dialog => {
    prompts.push(dialog.type());
    if (prompts.length === 1) await dialog.accept();
    else await dialog.dismiss();
  });
  const interval = page.locator('[name=notification_interval]');
  const owner = page.locator('#target-owner');
  await page.goto('http://localhost/settings');
  await interval.click();
  await interval.fill('17m');
  await owner.fill('sample');
  await page.locator('a').click();
  await page.waitForURL('**/logs');
  assert.deepEqual(prompts, ['beforeunload']);
  await page.goBack();
  await owner.click();
  assert.equal(await page.evaluate(() => window.persisted), false);
  assert.equal(await interval.inputValue(), '17m');
  await page.getByText('Add').click();
  assert.deepEqual(prompts, ['beforeunload', 'beforeunload']);
  assert.deepEqual(posts, []);
  assert.equal(await owner.inputValue(), 'sample');
  assert.equal(await interval.inputValue(), '17m');
  assert.match(await page.locator('#notice-example').textContent(), /17m/);
  await interval.fill('5m');
  await page.getByText('Add').click();
  assert.equal(prompts.length, 2);
  assert.deepEqual(posts, ['/settings/targets/add']);
} finally {
  await browser.close();
}
