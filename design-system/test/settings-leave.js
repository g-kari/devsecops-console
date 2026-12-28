import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { chromium } from 'playwright';

const template = readFileSync(new URL('../../internal/web/templates/settings.html', import.meta.url), 'utf8');
const feedback = template.match(/<script[^>]*id="settings-feedback-js">[\s\S]*?<\/script>/)[0];
const target = template.match(/<form method="POST" action="\/settings\/targets\/add"[\s\S]*?<\/form>/)[0]
  .replace(/{{if [^}]+}} required{{end}}/, '');
const body = `<form class="appearance-form"><input name="csrf_token"></form>
  <span id="display-status"></span><span id="general-status"></span><span id="notice-example"></span>
  <form class="settings-general" method="post" action="/settings">
    <input name="notify_min_severity"><input name="notification_interval">
    <button>Save</button><button type="reset">Reset</button>
  </form>${target}
  <form method="post" action="/other"><button>Other</button></form>
  <a href="/next">Next</a>${feedback}`;

const browser = await chromium.launch({ executablePath: process.env.CHROME_PATH });
try {
  const page = await browser.newPage();
  page.setDefaultTimeout(4000);
  const posts = [];
  await page.route('**/*', route => {
    const request = route.request();
    if (request.method() === 'POST') posts.push(new URL(request.url()).pathname);
    return route.fulfill({ contentType: 'text/html; charset=utf-8', body });
  });
  let prompts = 0;
  page.on('dialog', async dialog => {
    assert.equal(dialog.type(), 'beforeunload');
    prompts++;
    await dialog.dismiss();
  });
  const cancel = async action => {
    const before = prompts;
    await action();
    assert.equal(prompts, before + 1);
    assert.deepEqual(posts, []);
  };
  const owner = page.locator('#target-owner');
  const repo = page.locator('#target-repo');
  const interval = page.locator('[name=notification_interval]');
  const add = page.locator('form[action="/settings/targets/add"] button');
  const button = name => page.getByRole('button', { name, exact: true });
  const leave = () => page.locator('a').click();
  await page.goto('http://localhost/settings');
  await owner.click(); // Native leave prompts require user activation.
  await owner.fill('draft');
  await cancel(leave);
  await cancel(async () => {
    const prompt = page.waitForEvent('dialog');
    await page.evaluate(() => { setTimeout(() => location.reload(), 0); });
    await prompt;
  });
  assert.equal(await owner.inputValue(), 'draft');
  await cancel(() => button('Other').click());
  await interval.fill('17m');
  await cancel(() => add.click());
  await cancel(() => button('Save').click());
  await owner.fill('');
  await cancel(leave);
  assert.equal(await interval.inputValue(), '17m');
  await button('Reset').click();
  await repo.fill('project');
  await cancel(leave);
  await repo.fill('');
  const before = prompts;
  await page.reload();
  await owner.click();
  await owner.fill('explicit');
  await add.click();
  await interval.click();
  await interval.fill('17m');
  await button('Save').click();
  assert.equal(prompts, before);
  assert.deepEqual(posts, ['/settings/targets/add', '/settings']);
} finally {
  await browser.close();
}
