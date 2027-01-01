import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { chromium } from 'playwright';

const template = readFileSync(new URL('../../internal/web/templates/settings.html', import.meta.url), 'utf8');
const script = template.match(/<script[^>]*id="settings-directory-js">([\s\S]*?)<\/script>/)[1];
const result = 'observed-repos-1-bravo/shared';
const feedResult = 'rss-feeds-f123';
const deletedFeed = 'rss-feeds-d123';
function settings(action, earlier = '') {
  return `<div class="settings-workspace">
    <nav class="settings-directory"><div class="settings-search"><input id="settings-search"><button></button><span role="status"></span></div>
      <div id="settings-links"><a href="#observed-repos">Repos</a></div></nav>
    <div class="settings-content"><form><input id="target-owner"></form>
      <form class="settings-general"><input id="draft"><input name="revision" value="${action === 'include' ? 1 : 2}"><button id="settings-save"></button></form>
      ${action === 'rss' ? `<section class="card" id="rss-feeds" tabindex="-1">
        <div class="settings-list-filter" hidden><input id="filter-feeds" aria-controls="list-feeds"><span role="status"></span></div>
        <ul id="list-feeds"><li class="settings-entry"><strong>Shared</strong><button>停止</button></li>
          <li id="${deletedFeed}" role="status" tabindex="-1" hidden>解除前の配信元2の登録を解除しました。次の配信元は現在の2番目です。</li>
          <li class="settings-entry"><strong>Shared</strong><a href="https://example.invalid/">URL</a>
            <span id="${feedResult}" role="status" tabindex="-1" hidden>配信元2「Shared」を停止しました</span>
            <button aria-label="再開（配信元2「Shared」）">再開</button></li></ul>
      </section>` : ''}
      ${action ? `<section class="card" id="observed-repos" tabindex="-1">
        <div class="settings-list-filter" hidden><input id="filter-repos" aria-controls="list-repos"><span role="status"></span></div>
        <ul id="list-repos">${earlier}<li class="settings-entry"><strong>alpha/shared</strong></li>
        <li class="settings-entry"><strong>bravo/shared</strong><span id="${result}" tabindex="-1" role="status" hidden>bravo/shared saved</span>
        <form action="/settings/repositories/${action}"><button>${action}</button></form></li></ul></section>` : ''}
    </div></div><script>${script}</script>`;
}

const browser = await chromium.launch({ executablePath: process.env.CHROME_PATH });
try {
  const page = await browser.newPage();
  const session = await page.context().newCDPSession(page);
  page.setDefaultTimeout(4000);
  let action = 'include', gets = 0, earlier = '';
  let pending;
  await page.route('**/*', async route => {
    assert.equal(route.request().method(), 'GET');
    if (new URL(route.request().url()).pathname !== '/settings') return route.abort();
    gets++;
    await pending;
    if (action === 'error') return route.fulfill({ status: 500 });
    return route.fulfill({ contentType: 'text/html; charset=utf-8', body: settings(action, earlier) });
  });
  await page.goto('http://localhost/settings#' + result);
  const focused = () => page.evaluate(() => document.activeElement.id);
  assert.equal(await focused(), result);
  await page.keyboard.press('Enter');
  assert.equal(await focused(), result);
  const savedRepo = page.locator('[id="' + result + '"]');
  assert.equal(await savedRepo.evaluate(el => el.tabIndex), 0);
  await page.keyboard.press('Tab');
  assert.equal(await page.evaluate(() => document.activeElement.textContent), 'include');
  assert.equal(await savedRepo.evaluate(el => el.tabIndex), -1);
  await page.keyboard.press('Shift+Tab');
  assert.equal(await focused(), 'filter-repos');
  await page.locator('#filter-repos').fill('bravo');
  await page.locator('[role=status][tabindex]').focus();
  await page.evaluate(() => { document.querySelector('#draft').value = 'unsaved'; });
  await page.locator('#target-owner').fill('draft-org');
  for (action of ['include', 'exclude', '', 'error']) {
    let release;
    pending = new Promise(resolve => { release = resolve; });
    await page.evaluate(() => {
      dispatchEvent(new PageTransitionEvent('pagehide', { persisted: true }));
      dispatchEvent(new PageTransitionEvent('pageshow', { persisted: true }));
    });
    const section = page.locator('#observed-repos');
    try {
      const message = '監視状態を更新しています…';
      assert.equal(await section.getByRole('status').innerText(), message);
      // A DOM role can still match when inert removes the message from Chromium's AX tree.
      const { nodes } = await session.send('Accessibility.getFullAXTree');
      const text = nodes.find(node => !node.ignored && node.role.value === 'StaticText' && node.name.value === message);
      assert.ok(text, 'Missing refresh message in the accessibility tree');
      assert.ok(nodes.some(node => !node.ignored && node.nodeId === text.parentId && node.role.value === 'status'),
        'Refresh message must belong to a status live region');
      assert.equal(await section.locator('form').count(), 0);
      assert.equal(await page.locator('[role=status][tabindex]:visible').count(), 0);
      assert.notEqual(await focused(), result);
      await page.locator('#settings-search').focus();
    } finally {
      release();
    }
    await page.waitForFunction(expected => {
      const section = document.querySelector('#observed-repos');
      return !section.inert && !section.textContent.includes('更新しています') &&
        (section.querySelector('button')?.textContent ?? '') === expected;
    }, action === 'error' ? '監視状態を再取得' : action);
    assert.equal(await focused(), 'settings-search');
    if (!action) assert.match(await section.innerText(), /ありません/);
    if (action === 'error') assert.match(await section.innerText(), /取得できませんでした/);
    assert.equal(await page.locator('#draft').inputValue(), 'unsaved');
    const hasAction = action === 'include' || action === 'exclude';
    assert.equal(await section.locator('form').count(), hasAction ? 1 : 0);
    if (hasAction) {
      assert.equal(await section.locator('form').getAttribute('action'), '/settings/repositories/' + action);
      assert.equal(await section.locator('#filter-repos').inputValue(), 'bravo');
      assert.deepEqual(await section.locator('li:visible strong').allTextContents(), ['bravo/shared']);
    }
  }
  assert.equal(gets, 5);
  const section = page.locator('#observed-repos');
  const retry = section.getByRole('button', { name: '監視状態を再取得' });
  assert.equal(await retry.count(), 1);
  assert.equal(await section.locator('button').count(), 1);
  await retry.press('Enter');
  await section.getByText(/取得できませんでした/).waitFor();
  assert.equal(await retry.evaluate(el => el === document.activeElement), true);
  action = 'exclude';
  let release;
  pending = new Promise(resolve => { release = resolve; });
  try {
    await retry.press('Enter');
    await retry.press('Enter');
    assert.match(await section.getByRole('status').innerText(), /更新しています/);
    assert.equal(await section.locator('form').count(), 0);
  } finally {
    release();
  }
  await section.locator('form[action="/settings/repositories/exclude"]').waitFor();
  assert.equal(gets, 7);
  assert.equal(await focused(), 'observed-repos');
  assert.equal(await page.locator('#target-owner').inputValue(), 'draft-org');
  assert.equal(await page.locator('#draft').inputValue(), 'unsaved');
  assert.equal(await page.locator('.settings-general [name=revision]').inputValue(), '1');
  assert.equal(await page.locator('#filter-repos').inputValue(), 'bravo');
  action = 'rss';
  await page.goto('about:blank');
  await page.goto('http://localhost/settings#' + feedResult);
  assert.equal(await focused(), feedResult);
  assert.equal(new URL(page.url()).hash, '#rss-feeds');
  const tree = await session.send('Accessibility.getFullAXTree');
  assert.ok(tree.nodes.some(node => !node.ignored && node.role.value === 'status' &&
    node.name.value === '配信元2「Shared」を停止しました' && node.properties.some(p => p.name === 'focused' && p.value.value)));
  await page.keyboard.press('Enter');
  assert.equal(await focused(), feedResult);
  const savedFeed = page.locator('#' + feedResult);
  assert.equal(await savedFeed.evaluate(el => el.tabIndex), 0);
  await page.keyboard.press('Tab');
  assert.equal(await page.evaluate(() => document.activeElement.getAttribute('aria-label')), '再開（配信元2「Shared」）');
  assert.equal(await savedFeed.evaluate(el => el.tabIndex), -1);
  await page.keyboard.press('Shift+Tab');
  assert.equal(await page.evaluate(() => document.activeElement.textContent), 'URL');
  await page.goto('about:blank');
  await page.goto('http://localhost/settings#' + feedResult);
  assert.equal(await focused(), feedResult);
  await page.keyboard.press('Shift+Tab');
  assert.equal(await page.evaluate(() => document.activeElement.textContent), 'URL');
  await page.keyboard.press('Shift+Tab');
  const searchFeeds = page.getByRole('button', { name: '配信元の検索に戻る' });
  assert.equal(await searchFeeds.and(page.locator(':focus')).count(), 1);
  await page.keyboard.press('Enter');
  assert.equal(await focused(), 'filter-feeds');
  await page.locator('#filter-feeds').fill('other');
  assert.equal(await searchFeeds.count(), 0);
  await page.locator('#filter-feeds').clear();
  assert.equal(await focused(), 'filter-feeds');
  await page.reload();
  assert.equal(await page.locator('#' + feedResult).isHidden(), true);
  await page.goto('about:blank');
  await page.goto('http://localhost/settings#rss-feeds-dead');
  assert.equal(await focused(), 'rss-feeds');
  assert.equal(await page.locator('#' + feedResult).isHidden(), true);
  await page.goto('about:blank');
  await page.goto('http://localhost/settings#' + deletedFeed);
  assert.equal(await focused(), deletedFeed);
  await page.keyboard.press('Enter');
  assert.equal(await focused(), deletedFeed);
  await page.keyboard.press('Tab');
  assert.equal(await page.evaluate(() => document.activeElement.textContent), 'URL');
  await page.goto('about:blank');
  await page.goto('http://localhost/settings#' + deletedFeed);
  assert.equal(await focused(), deletedFeed);
  await page.keyboard.press('Shift+Tab');
  const back = page.getByRole('button', { name: '配信元の検索に戻る' });
  assert.equal(await back.and(page.locator(':focus')).count(), 1);
  await page.keyboard.press('Enter');
  assert.equal(await focused(), 'filter-feeds');
  await page.locator('#filter-feeds').fill('other');
  assert.equal(await back.count(), 0);
  assert.equal(await page.locator('#' + deletedFeed).isHidden(), true);

  action = 'exclude';
  earlier = Array.from({ length: 38 }, (_, i) =>
    `<li class="settings-entry"><strong>owner-${i}/shared</strong><button>除外</button></li>`).join('');
  await page.goto('about:blank');
  await page.goto('http://localhost/settings#' + result);
  assert.equal(await focused(), result);
  await page.keyboard.press('Shift+Tab');
  const searchRepos = page.getByRole('button', { name: 'リポジトリの検索に戻る' });
  assert.equal(await searchRepos.and(page.locator(':focus')).count(), 1);
  const repoTree = await session.send('Accessibility.getFullAXTree');
  assert.ok(repoTree.nodes.some(node => !node.ignored && node.role.value === 'button' &&
    node.name.value === 'リポジトリの検索に戻る' && node.properties.some(p => p.name === 'focused' && p.value.value)));
  await page.keyboard.press('Enter');
  assert.equal(await focused(), 'filter-repos');
  await page.keyboard.type('owner-37');
  assert.deepEqual(await page.locator('#list-repos li:visible strong').allTextContents(), ['owner-37/shared']);
  assert.equal(await searchRepos.count(), 0);

  // Reverse Tab can land on a visible action while its wrapped owner is above the viewport.
  await page.setViewportSize({ width: 320, height: 720 });
  earlier = [1, 2, 3, 4, 5, 6].map(i =>
    `<li class="settings-entry"><strong>owner-${i}/${'x'.repeat(100)}</strong>
      <div class="settings-actions"><span>監視中</span><form><button>除外</button></form></div></li>`).join('');
  await page.goto('about:blank');
  await page.goto('http://localhost/settings#observed-repos');
  await page.addStyleTag({ content: '#list-repos strong { display:block; overflow-wrap:anywhere; line-height:24px }' });
  const actions = page.locator('#list-repos .settings-actions button');
  await actions.nth(2).focus();
  const previous = page.locator('#list-repos li').nth(1);
  await previous.evaluate(row => scrollBy(0, row.querySelector('strong').getBoundingClientRect().top + 32));
  await page.keyboard.press('Shift+Tab');
  assert.equal(await actions.nth(1).evaluate(el => el === document.activeElement), true);
  assert.ok(await previous.evaluate(row => ['strong', 'span', 'button'].every(selector => {
    const rect = row.querySelector(selector).getBoundingClientRect();
    return rect.top >= 0 && rect.bottom <= innerHeight;
  })), 'Show the owner, monitoring state and action together on reverse Tab');
} finally {
  await browser.close();
}
