import assert from 'node:assert/strict';
import { chromium, firefox } from 'playwright';
import { checkIdentity } from './repository-identity.mjs';

// Reuse both browsers and split the stacked and side-by-side checks across runs.
const [origin, width, identityOrigin] = process.argv.slice(2);
const identityWidth = width === '320' ? 320 : 640;
async function checkFocusOutline() {
  const gecko = await firefox.launch();
  try {
    const page = await gecko.newPage({ viewport: { width: Number(width), height: 800 }, serviceWorkers: 'block' });
    const unexpected = [];
    await page.route('**/*', route => {
      const request = route.request();
      if (new URL(request.url()).origin === origin && request.method() === 'GET') return route.continue();
      unexpected.push(request.method());
      return route.abort();
    });
    await page.goto(origin + '/settings#observed-repos');
    const buttons = page.locator('#list-repos .settings-actions button');
    const reverse = width === '1440';
    await buttons.nth(reverse ? 2 : 0).focus();
    // Leave room for the offset alone. Firefox considers the button itself visible.
    const before = await buttons.nth(1).evaluate((button, reverse) => {
      const rect = button.getBoundingClientRect();
      scrollBy({ top: reverse ? rect.top - 2 : rect.bottom - innerHeight + 2, behavior: 'instant' });
      const positioned = button.getBoundingClientRect();
      return reverse ? positioned.top : innerHeight - positioned.bottom;
    }, reverse);
    assert.ok(Math.abs(before - 2) <= 1, `Expected 2px at the ${reverse ? 'top' : 'bottom'} edge before Tab, got ${before}px`);
    await page.keyboard.press(reverse ? 'Shift+Tab' : 'Tab');
    const edge = await buttons.nth(1).evaluate(button => {
      const style = getComputedStyle(button);
      return {
        focused: button.matches(':focus-visible'),
        space: Math.min(button.getBoundingClientRect().top, innerHeight - button.getBoundingClientRect().bottom),
        outline: parseFloat(style.outlineWidth) + parseFloat(style.outlineOffset),
      };
    });
    assert.ok(edge.focused && edge.outline >= 5 && edge.space >= edge.outline, JSON.stringify(edge));
    assert.deepEqual(unexpected, []);
    await checkIdentity(gecko, identityOrigin, identityWidth);
  } finally {
    await gecko.close();
  }
}

await checkFocusOutline();
const browser = await chromium.launch({ executablePath: process.env.CHROME_PATH });
try {
  const context = await browser.newContext({
    viewport: { width: Number(width), height: 800 }, serviceWorkers: 'block',
  });
  context.setDefaultTimeout(5000);
  const blocked = [], posts = [];
  await context.route('**/*', route => {
    const request = route.request();
    const url = new URL(request.url());
    if (url.origin !== origin) {
      blocked.push(url.origin);
      return route.abort();
    }
    if (request.method() === 'POST') posts.push(url.pathname);
    return route.continue();
  });
  const page = await context.newPage();
  const search = page.locator('#filter-repos');
  const rows = page.locator('#list-repos > li');
  const target = rows.nth(2);
  const result = target.locator('[role=status]:focus');
  const press = key => page.keyboard.press(key);
  async function checkFocusedButton(name) {
    const focused = target.getByRole('button', { name, exact: true }).and(page.locator(':focus'));
    assert.equal(await focused.count(), 1, 'Expected focus on ' + name);
  }
  async function checkRows(state) {
    assert.deepEqual(await rows.evaluateAll(items => items.map(row => [
      row.querySelector('strong').textContent, row.querySelector('.settings-actions span').textContent,
    ])), [
      ['alpha/shared', '監視中'], ['bravo/shared', '監視中'], ['charlie/shared', state],
      ...['delta', 'echo', 'foxtrot', 'golf', 'hotel', 'india', 'juliet', 'kilo', 'lima'].map(owner => [owner + '/shared', '監視中']),
    ]);
  }
  await page.goto(origin + '/settings#observed-repos');
  await checkRows('監視中');
  const exclude = 'charlie/shared を対象外にする', include = 'charlie/shared の監視を再開';
  const expected = [];
  for (const [action, next, path, state, other] of [
    [exclude, include, 'exclude', '対象外', 'alpha'],
    [include, exclude, 'include', '監視中', 'bravo'],
  ]) {
    await search.fill('charlie');
    assert.deepEqual(await rows.locator('strong:visible').allTextContents(), ['charlie/shared']);
    const response = page.waitForResponse(r => r.request().method() === 'POST');
    await target.getByRole('button', { name: action, exact: true }).press('Enter');
    const saved = await response;
    assert.equal(saved.status(), 303);
    expected.push('/settings/repositories/' + path);
    const name = 'charlie/shared の設定は保存済みです（' + state + '）';
    await result.and(page.getByRole('status', { name, exact: true })).waitFor();
    await checkRows(state);
    await press('Tab');
    await checkFocusedButton(next);
    await press('Shift+Tab');
    await checkFocusedButton('リポジトリの検索に戻る');

    // Reopen the saved result to test reverse Tab directly from its initial focus.
    await page.goto('about:blank');
    await page.goto(new URL(saved.headers().location, origin).href);
    await result.waitFor();
    await press('Shift+Tab');
    await checkFocusedButton('リポジトリの検索に戻る');
    await press('Enter');
    assert.equal(await search.evaluate(el => el === document.activeElement), true);
    await page.keyboard.type(other);
    assert.deepEqual(await rows.locator('strong:visible').allTextContents(), [other + '/shared']);
    await checkRows(state);
    assert.deepEqual(posts, expected);
  }
  assert.deepEqual(blocked, []);
  await checkIdentity(browser, identityOrigin, identityWidth);
  console.log('Repository return passed ' + width);
} finally {
  await browser.close();
}
