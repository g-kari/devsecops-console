import assert from 'node:assert/strict';
import { chromium } from 'playwright';

const [origin, width] = process.argv.slice(2);
const browser = await chromium.launch({ executablePath: process.env.CHROME_PATH });
try {
  const context = await browser.newContext({
    viewport: { width: Number(width), height: 800 }, serviceWorkers: 'block',
  });
  context.setDefaultTimeout(5000);
  const blocked = [], posts = [], expected = [];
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
  const client = await context.newCDPSession(page);
  const press = key => page.keyboard.press(key);
  const url = suffix => 'https://example.invalid/' + suffix;
  const rows = page.locator('#list-feeds .settings-entry');
  const search = page.locator('#filter-feeds');
  async function focused(role, name) {
    const { nodes } = await client.send('Accessibility.getFullAXTree');
    assert.deepEqual(nodes.filter(n => !n.ignored && n.role.value === role &&
      n.properties?.some(p => p.name === 'focused' && p.value.value)).map(n => n.name.value), [name]);
  }
  async function change(index, action, message, remaining) {
    const operation = { 登録解除: 'delete', 編集を保存: 'edit', 停止: 'toggle', 再開: 'toggle' }[action];
    const path = '/settings/rss/' + index + '/' + operation;
    expected.push(path);
    const response = page.waitForResponse(r => r.request().method() === 'POST');
    await page.getByRole('button', { name: action + '（配信元' + (index + 1) + '「Shared」）', exact: true }).press('Enter');
    const saved = await response;
    assert.equal(saved.status(), 303);
    await page.locator('#rss-feeds [role=status]:focus').waitFor();
    await focused('status', message);
    assert.deepEqual(await rows.evaluateAll(items => items.map(row => [
      row.querySelector('strong').textContent, row.querySelector('a').href, row.querySelector('.badge').textContent,
    ])), remaining.map(([id, state]) => ['Shared', url(id), state]));
    await page.evaluate(() => document.addEventListener('submit', () => { window.submitted = true; }, true));
    await press('Enter');
    assert.equal(await page.evaluate(() => !!window.submitted), false);
    await focused('status', message);
    await press('Tab');
    assert.deepEqual(posts, expected);
    return new URL(saved.headers().location, origin).href;
  }
  async function backToSearch(result, suffix, toggle) {
    // Start again at the saved result, without another mutation or synthetic focus.
    await page.goto('about:blank');
    await page.goto(result);
    await page.locator('#rss-feeds [role=status]:focus').waitFor();
    if (toggle) {
      await press('Shift+Tab');
      await focused('link', url(suffix));
    }
    await press('Shift+Tab');
    await focused('button', '配信元の検索に戻る');
    await press('Enter');
    assert.equal(await search.evaluate(el => el === document.activeElement), true);
    await page.keyboard.type(url(suffix));
    assert.deepEqual(await rows.locator('a:visible').allTextContents(), [url(suffix)]);
    assert.equal(await page.getByRole('button', { name: '配信元の検索に戻る' }).count(), 0);
    assert.deepEqual(posts, expected);
  }

  await page.goto(origin + '/settings#rss-feeds');
  const a = ['a', '有効'], c = ['c', '有効'];
  await search.pressSequentially(url('old'));
  await rows.nth(1).locator('summary').press('Enter');
  await rows.nth(1).locator('input[name=url]').fill(url('b'));
  const edited = await change(1, '編集を保存', '配信元2「Shared」の編集を保存しました', [a, ['b', '有効'], c]);
  assert.equal(await rows.nth(1).locator('summary:focus').count(), 1);
  await backToSearch(edited, 'c', false);
  await search.fill(url('b'));
  const deleted = await change(1, '登録解除', '解除前の配信元2の登録を解除しました。次の配信元は現在の2番目です。', [a, c]);
  await focused('link', url('c'));
  await backToSearch(deleted, 'c', false);
  for (const [action, next, state] of [['停止', '再開', '停止中'], ['再開', '停止', '有効']]) {
    const toggled = await change(1, action, '配信元2「Shared」を' + action + 'しました', [a, ['c', state]]);
    await focused('button', next + '（配信元2「Shared」）');
    await backToSearch(toggled, 'c', true);
  }
  await change(1, '登録解除', '解除前の配信元2の登録を解除しました。現在の末尾は1番目です。', [a]);
  await focused('link', url('a'));
  await change(0, '登録解除', '最後の配信元の登録を解除しました。定期取得は停止しました。', []);
  await focused('textbox', 'フィード名');
  assert.equal(await page.locator('#rss-name:focus').count(), 1);
  assert.deepEqual(blocked, []);
  console.log('RSS return passed ' + width);
} finally {
  await browser.close();
}
