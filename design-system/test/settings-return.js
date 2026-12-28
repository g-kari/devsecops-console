import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { chromium } from 'playwright';

const template = readFileSync(new URL('../../internal/web/templates/settings.html', import.meta.url), 'utf8');
const script = template.match(/<script[^>]*id="settings-directory-js">([\s\S]*?)<\/script>/)[1];
const result = 'observed-repos-1-bravo/shared';
function settings(action) {
  return `<div class="settings-workspace">
    <nav class="settings-directory"><div class="settings-search"><input id="settings-search"><button></button><span role="status"></span></div>
      <div id="settings-links"><a href="#observed-repos">Repos</a></div></nav>
    <div class="settings-content"><form class="settings-general"><input id="draft"><button id="settings-save"></button></form>
      ${action ? `<section class="card" id="observed-repos" tabindex="-1">
        <div class="settings-list-filter" hidden><input id="filter-repos" aria-controls="list-repos"><span role="status"></span></div>
        <ul id="list-repos"><li class="settings-entry"><strong>alpha/shared</strong></li>
        <li class="settings-entry"><strong>bravo/shared</strong><span id="${result}" tabindex="-1" role="status" hidden>bravo/shared saved</span>
        <form action="/settings/repositories/${action}"><button>${action}</button></form></li></ul></section>` : ''}
    </div></div><script>${script}</script>`;
}

const browser = await chromium.launch({ executablePath: process.env.CHROME_PATH });
try {
  const page = await browser.newPage();
  const session = await page.context().newCDPSession(page);
  page.setDefaultTimeout(4000);
  let action = 'include', gets = 0;
  let pending;
  await page.route('**/*', async route => {
    assert.equal(route.request().method(), 'GET');
    if (new URL(route.request().url()).pathname !== '/settings') return route.abort();
    gets++;
    await pending;
    if (action === 'error') return route.fulfill({ status: 500 });
    return route.fulfill({ contentType: 'text/html; charset=utf-8', body: settings(action) });
  });
  await page.goto('http://localhost/settings#' + result);
  const focused = () => page.evaluate(() => document.activeElement.id);
  assert.equal(await focused(), result);
  await page.keyboard.press('Enter');
  await page.keyboard.press('Tab');
  assert.equal(await page.evaluate(() => document.activeElement.textContent), 'include');
  await page.locator('#filter-repos').fill('bravo');
  await page.locator('[role=status][tabindex]').focus();
  await page.evaluate(() => { document.querySelector('#draft').value = 'unsaved'; });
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
    }, action === 'error' ? '' : action);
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
} finally {
  await browser.close();
}
