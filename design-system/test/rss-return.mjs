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

  async function visibleNumber(label, number, text = number) {
    assert(await label.evaluate((el, [number, expected]) => {
      const node = el.firstChild;
      if (node?.data?.trim() !== expected || !el.checkVisibility({ opacityProperty: true, visibilityProperty: true })) return false;
      // checkVisibility checks the opacity property, but misses CSS filters.
      for (let current = el; current; current = current.parentElement) {
        if (/(?:^| )opacity\(0%?\)/.test(getComputedStyle(current).filter)) return false;
      }
      const style = getComputedStyle(el);
      if ([style.color, style.webkitTextFillColor].some(color => color.endsWith(', 0)'))) return false;
      const range = document.createRange();
      const start = node.data.indexOf(number);
      for (let i = start; i < start + number.length; i++) {
        range.setStart(node, i);
        range.setEnd(node, i + 1);
        const r = range.getBoundingClientRect();
        if (!r.width || !r.height || r.top < 0 || r.bottom > innerHeight || r.left < 0 || r.right > innerWidth ||
            document.elementFromPoint(r.x + r.width / 2, r.y + r.height / 2) !== el) return false;
      }
      return true;
    }, [number, text]), text);
  }

  await page.goto(origin + '/settings#rss-feeds');
  const a = ['a', '有効'], c = ['c', '有効'];
  await page.setViewportSize({ width: Number(width), height: 568 });
  for (const [index, draft] of [[0, 'draft-a'], [2, 'draft-c'], [1, 'draft-b']]) {
    const row = rows.nth(index);
    const number = '配信元' + (index + 1);
    await row.locator('a').evaluate(link => link.scrollIntoView({ block: 'center', behavior: 'instant' }));
    await visibleNumber(row.locator('div').first(), number);
    await row.locator('summary').press('Enter');
    await row.locator('[name=name]').fill(draft);
    await row.locator('[name=url]').fill(url(draft));
    for (const key of ['Tab', 'Shift+Tab']) {
      if (key === 'Shift+Tab') await press('Tab');
      // Start at the adjacent control with the registered URL above the narrow viewport.
      const from = key === 'Tab' ? '[name=url]:focus' : '[type=reset]:focus';
      await row.locator(from).evaluate(control => window.scrollBy({
        top: control.getBoundingClientRect().top - 140, behavior: 'instant',
      }));
      await press(key);
      await focused('button', '編集を保存（' + number + '「Shared」）');
      await visibleNumber(row.locator('details button[type=submit]:focus'), number, '編集を保存（' + number + '）');
      if (width === '320') {
        assert(await row.locator('a').evaluate(link => link.getBoundingClientRect().bottom <= 0));
      }
    }
  }
  const values = () => rows.evaluateAll(items => items.map(row =>
    ['name', 'url'].map(field => row.querySelector('input[name=' + field + ']').value)));
  const drafts = ['draft-a', 'draft-b', 'draft-c'].map(draft => [draft, url(draft)]);
  await page.evaluate(() => document.addEventListener('submit', () => { window.submitted = true; }, true));
  for (const [index, original, next] of [[0, 'a', 'old'], [1, 'old', 'c']]) {
    const number = '配信元' + (index + 1);
    const cancel = '取り消す（' + number + '「Shared」）';
    await search.fill(url('c'));
    assert.deepEqual(await rows.locator('a:visible').allTextContents(), [url('c')]);
    await page.getByRole('button', { name: number + 'のURLに戻る', exact: true }).press('Enter');
    assert.equal(await rows.nth(index).locator('[name=url]:focus').count(), 1);
    assert.deepEqual(await values(), drafts);
    await press('Tab');
    await focused('button', '編集を保存（' + number + '「Shared」）');
    await press('Tab');
    await focused('button', cancel);
    await press('Tab');
    await focused('link', url(next));
    await press('Shift+Tab');
    await focused('button', cancel);
    await press('Enter');
    drafts[index] = ['Shared', url(original)];
    assert.deepEqual(await values(), drafts);
    await focused('button', cancel);
    assert.equal(await page.evaluate(() => !!window.submitted), false);
  }
  assert.deepEqual(posts, []);
  await rows.nth(1).locator('summary').press('Enter');
  await page.setViewportSize({ width: Number(width), height: 800 });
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
