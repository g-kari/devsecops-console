import assert from 'node:assert/strict';
import { chromium, firefox } from 'playwright';

const [origin, id, width, b] = process.argv.slice(2);
const entry = tab => tab.locator('.deployment-entry').filter({ hasText: b });
const detail = origin + '/findings/' + id;
const browser = await chromium.launch({ executablePath: process.env.CHROME_PATH });
try {
  const context = await browser.newContext({
    viewport: { width: Number(width), height: 800 }, serviceWorkers: 'block',
  });
  context.setDefaultTimeout(10000);
  const blocked = [];
  const posts = [];
  const intercept = route => {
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
  };
  await context.route('**/*', intercept);

  const page = await context.newPage();
  await page.goto(detail);
  await page.locator('#deployment a.deployment-edit').click();
  await entry(page).locator('[name=version]').fill('stale');
  const other = await context.newPage();
  await other.goto(page.url());
  // With both confirmations open, each action must identify its own environment.
  const environments = [b.slice(0, -1) + 'A', b];
  await openConfirmations(other, environments);
  assert.deepEqual(posts, []);
  const client = await context.newCDPSession(other);
  const { nodes } = await client.send('Accessibility.getFullAXTree');
  const actions = nodes.filter(n => ['DisclosureTriangle', 'button'].includes(n.role.value))
    .map(n => n.name.value.replace(/\s+/g, ' ')).filter(name => name.includes('削除'));
  assert.deepEqual(actions.sort(), environments.flatMap(env => [
    'この環境の入力を削除 ' + env, '削除を確定 ' + env,
  ]).sort());
  await checkNavigation(other, environments);
  const gecko = await firefox.launch();
  try {
    const tab = await gecko.newPage({ serviceWorkers: 'block' });
    await tab.route('**/*', intercept);
    await tab.goto(page.url());
    await openConfirmations(tab, environments);
    await checkNavigation(tab, environments);
  } finally {
    await gecko.close();
  }
  assert.deepEqual(posts, []);
  await other.setViewportSize({ width: Number(width), height: 800 });
  await other.getByRole('button', { name: '削除を確定 ' + b, exact: true }).press('Enter');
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
console.log('Deployment deletion passed ' + width);

async function openConfirmations(other, environments) {
  for (const env of environments) {
    const row = other.locator('.deployment-entry').filter({ hasText: env });
    await row.locator('summary').press('Enter');
    await other.keyboard.press('Tab');
    assert(await row.locator('[value=delete]:focus').count());
    await other.keyboard.press('Shift+Tab');
    assert(await row.locator('summary:focus').count());
  }
}

async function checkNavigation(other, environments) {
  const first = other.locator('.deployment-entry').filter({ hasText: environments[0] });
  const confirm = first.locator('[value=delete]');
  const checkConfirmation = async direction => {
    const visible = await first.evaluate((row, env) => {
      const button = row.querySelector('[value=delete]');
      const readable = (label, start, end) => {
        const range = document.createRange();
        range.setStart(label.firstChild, start);
        range.setEnd(label.firstChild, end);
        const r = range.getBoundingClientRect();
        return r.top >= 0 && r.bottom <= innerHeight && r.left >= 0 && r.right <= innerWidth &&
          label.contains(document.elementFromPoint(r.x + r.width / 2, r.y + r.height / 2));
      };
      const suffix = [...row.querySelectorAll('h2, .deployment-fields button, details p')].some(label => {
        const start = label.firstChild.data.indexOf(env);
        return start >= 0 && readable(label, start + env.length - 1, start + env.length);
      });
      return { focus: button === document.activeElement, suffix,
        action: readable(button, 0, button.firstChild.length) };
    }, environments[0]);
    assert.deepEqual(visible, { focus: true, suffix: true, action: true }, direction);
  };
  // Firefox can leave the action partly below the viewport at intermediate heights.
  for (const height of [800, 220, 180, 160]) {
    await other.setViewportSize({ width: Number(width), height });
    await first.locator('summary').evaluate(summary => {
      summary.scrollIntoView({ behavior: 'instant', block: 'center' });
      summary.focus({ preventScroll: true });
    });
    await other.keyboard.press('Tab');
    await checkConfirmation('Tab at height ' + height);
    // Reverse Tab with the button just inside the viewport and its label above it.
    await entry(other).locator('[name=version]').focus();
    await confirm.evaluate(button => window.scrollBy({
      behavior: 'instant', top: button.getBoundingClientRect().top - 12,
    }));
    await other.keyboard.press('Shift+Tab');
    await checkConfirmation('Shift+Tab at height ' + height);
  }
}
