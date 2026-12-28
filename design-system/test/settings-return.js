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
        <ul id="list-repos"><li><span id="${result}" tabindex="-1" role="status" hidden>bravo/shared saved</span>
        <form action="/settings/repositories/${action}"><button>${action}</button></form></li></ul></section>` : ''}
    </div></div><script>${script}</script>`;
}

const browser = await chromium.launch({ executablePath: process.env.CHROME_PATH });
try {
  const page = await browser.newPage();
  page.setDefaultTimeout(4000);
  let action = 'include', gets = 0;
  await page.route('**/*', route => {
    assert.equal(route.request().method(), 'GET');
    if (new URL(route.request().url()).pathname !== '/settings') return route.abort();
    gets++;
    return route.fulfill({ contentType: 'text/html', body: settings(action) });
  });
  await page.goto('http://localhost/settings#' + result);
  const focused = () => page.evaluate(() => document.activeElement.id);
  assert.equal(await focused(), result);
  await page.keyboard.press('Enter');
  await page.keyboard.press('Tab');
  assert.equal(await page.evaluate(() => document.activeElement.textContent), 'include');
  await page.locator('[role=status][tabindex]').focus();
  await page.evaluate(() => { document.querySelector('#draft').value = 'unsaved'; });
  for (action of ['include', 'exclude', '']) {
    await page.evaluate(() => {
      dispatchEvent(new PageTransitionEvent('pagehide', { persisted: true }));
      dispatchEvent(new PageTransitionEvent('pageshow', { persisted: true }));
    });
    assert.equal(await page.locator('[role=status]:visible').count(), 0);
    assert.notEqual(await focused(), result);
    await page.waitForFunction(expected => {
      const section = document.querySelector('#observed-repos');
      return !section.inert && (section.querySelector('button')?.textContent ?? '') === expected;
    }, action);
    assert.equal(await page.locator('#draft').inputValue(), 'unsaved');
    assert.equal(await page.locator('#observed-repos form').count(), action ? 1 : 0);
    if (action) assert.equal(await page.locator('#observed-repos form').getAttribute('action'), '/settings/repositories/' + action);
  }
  assert.equal(gets, 4);
} finally {
  await browser.close();
}
