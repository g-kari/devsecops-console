import assert from 'node:assert/strict';
import { chromium, firefox } from 'playwright';

const [origin, id, b] = process.argv.slice(2);
const detail = origin + '/findings/' + id;
const entry = page => page.locator('.deployment-entry').filter({ hasText: b });
const failures = [];
let updates = 0;
for (const engine of [chromium, firefox]) {
  const browser = await engine.launch(engine === chromium ? { executablePath: process.env.CHROME_PATH } : {});
  try {
    for (const colorScheme of ['light', 'dark']) {
      const context = await browser.newContext({ colorScheme, serviceWorkers: 'block' });
      context.setDefaultTimeout(8000);
      const posts = [];
      const blocked = [];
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
      const other = await context.newPage();
      await page.goto(detail);
      const edit = await page.locator('#deployment a.deployment-edit').getAttribute('href');
      for (const width of [320, 1440]) {
        for (const height of [160, 180, 220, 800]) {
          const key = [engine.name(), colorScheme, width, height].join(' ');
          await page.setViewportSize({ width, height });
          await page.goto(origin + edit);
          await other.goto(origin + edit);
          const latest = 'latest-' + ++updates;
          await entry(other).locator('[name=version]').fill(latest);
          await entry(other).locator('.deployment-fields button').click();
          await other.waitForURL(detail + '#deployment');
          await page.bringToFront();
          await entry(page).locator('summary').press('Enter');
          await page.keyboard.press('Tab');
          assert.equal(await entry(page).locator('[value=delete]:focus').count(), 1);
          assert.deepEqual(posts, [['save', b]]);
          const [response] = await Promise.all([
            page.waitForResponse(r => r.request().method() === 'POST'),
            page.keyboard.press('Enter'),
          ]);
          assert.equal(response.status(), 409);
          await page.locator('[role=alert]:focus').waitFor();
          assert.equal(await page.evaluate(() => getComputedStyle(document.documentElement).colorScheme), colorScheme);
          await page.keyboard.press('Tab');
          assert.equal(await page.locator('[role=alert] a:focus').count(), 1);
          await page.keyboard.press('Enter');
          const immediate = await page.evaluate(measure, b);
          const namedField = entry(page).getByRole('textbox', { name: '配備版（任意） ' + b, exact: true });
          assert.equal(await namedField.count(), 1, key);
          // Sample again after any native fragment scrolling.
          await page.waitForTimeout(850);
          const settled = await page.evaluate(measure, b);
          for (const sample of [immediate, settled]) {
            if (!sample.focus || sample.value !== latest || !sample.input || !(sample.heading || sample.save)) failures.push({ key, sample });
          }
          assert.equal(await namedField.count(), 1, key);
          assert.deepEqual(posts.splice(0), [['save', b], ['delete', b]]);
          assert.deepEqual(blocked, []);
        }
      }
      await context.close();
    }
  } finally {
    await browser.close();
  }
}
assert.deepEqual(failures, []);
console.log('Deployment identity passed');

function measure(env) {
  const row = [...document.querySelectorAll('.deployment-entry')].find(el => el.querySelector('h2').textContent.includes(env));
  const field = row.querySelector('[name=version]');
  const visible = (el, r) => r.top >= 0 && r.bottom <= innerHeight && r.left >= 0 && r.right <= innerWidth &&
    el.contains(document.elementFromPoint(r.x + r.width / 2, r.y + r.height / 2));
  function suffix(selector) {
    const el = row.querySelector(selector);
    const range = document.createRange();
    const start = el.firstChild.data.indexOf(env);
    if (start < 0) return false;
    const end = start + env.length;
    range.setStart(el.firstChild, end - 1);
    range.setEnd(el.firstChild, end);
    return visible(el, range.getBoundingClientRect());
  }
  return { focus: document.activeElement === field, value: field.value, input: visible(field, field.getBoundingClientRect()),
    heading: suffix('h2'), save: suffix('.deployment-fields button'), y: field.getBoundingClientRect().top };
}
