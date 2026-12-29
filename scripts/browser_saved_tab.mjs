// Use Chrome's real tab visibility. Playwright's focus emulation keeps background pages visible.
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { setTimeout as delay } from 'node:timers/promises';
import { CDP } from './browser_console_qa.mjs';

const [, , origin, profile] = process.argv;
assert.match(origin, /^http:\/\/127\.0\.0\.1:\d+$/);
const saved = '/findings/saved';
const catalog = saved + '/private';
const ready = "document.querySelector('#saved-access')?.textContent === '本人用の検索は 1 件です。'";
const chrome = spawn(process.env.CHROME_PATH, [
  '--headless=new', '--remote-debugging-pipe', '--user-data-dir=' + profile,
  '--disable-background-networking', '--disable-sync', '--no-first-run', 'about:blank',
], { stdio: ['ignore', 'ignore', 'ignore', 'pipe', 'pipe'] });
const exited = once(chrome, 'exit');
const client = new CDP(chrome.stdio[3], chrome.stdio[4]);

async function until(condition, label) {
  const deadline = Date.now() + 10000;
  while (Date.now() < deadline) {
    if (await condition()) return;
    await delay(20);
  }
  assert.fail('Timeout awaiting ' + label);
}

async function check(other, personal, pending, manual) {
  const { targetId } = await client.call('Target.createTarget', { url: 'about:blank' });
  const { sessionId } = await client.call('Target.attachToTarget', { targetId, flatten: true });
  const send = (method, params) => client.call(method, params, sessionId);
  async function evaluate(expression) {
    const { result, exceptionDetails } = await send('Runtime.evaluate', { expression, returnByValue: true });
    assert.ifError(exceptionDetails);
    return result.value;
  }
  async function enter() {
    for (const type of ['keyDown', 'keyUp']) {
      await send('Input.dispatchKeyEvent', { type, key: 'Enter', code: 'Enter', windowsVirtualKeyCode: 13, text: type === 'keyDown' ? '\r' : '' });
    }
  }

  const result = (personal ? catalog : saved) + '/results';
  const calls = [];
  const statuses = [];
  let returning;
  client.listeners = [event => {
    if (event.sessionId !== sessionId) return;
    if (event.method === 'Network.responseReceived' && event.params.response.url === origin + catalog) {
      statuses.push(event.params.response.status);
    }
    if (event.method !== 'Fetch.requestPaused') return;
    const { requestId, request } = event.params;
    const url = new URL(request.url);
    assert.equal(url.origin, origin);
    const path = url.pathname;
    if (path === catalog || path.endsWith('/results')) calls.push(path);
    // Hold the search until the application aborts it on hide.
    if (pending && path === result) return;
    if (path === catalog && calls.length === 3) {
      returning = requestId;
      return;
    }
    void send('Fetch.continueRequest', { requestId });
  }];
  await send('Network.enable');
  await send('Fetch.enable');
  await send('Emulation.setDeviceMetricsOverride', { width: 320, height: 568, deviceScaleFactor: 1, mobile: false });
  await send('Page.navigate', { url: origin + saved });
  await until(() => evaluate(ready), 'initial catalog');
  await evaluate(`{
    window.transitions = [];
    document.addEventListener('visibilitychange', event => {
      if (event.isTrusted) window.transitions.push(document.visibilityState);
    });
    if (${personal}) {
      const picker = document.querySelector('#saved-catalog');
      picker.selectedIndex = 1;
      picker.dispatchEvent(new Event('change'));
      document.querySelector('#saved-open').focus();
    } else {
      document.querySelector('#saved-q').value = 'browser';
      document.querySelector('#saved-name').value = 'temporary';
      document.querySelector('#saved-save').focus();
    }
    document.activeElement.scrollIntoView({behavior:'instant', block:'center'});
  }`);
  await enter();
  await until(() => calls.includes(result), 'search request');
  if (pending) {
    assert.ok(await evaluate("document.querySelector('#saved-output[aria-busy=true]') !== null"));
  } else {
    await until(() => evaluate("!!document.querySelector('#saved-result')"), 'rendered result');
    await evaluate("document.querySelector('#saved-result').scrollIntoView({behavior:'instant'})");
    assert.ok(await evaluate("document.querySelector('#saved-result').getBoundingClientRect().height > 0"));
  }
  await client.call('Target.activateTarget', { targetId: other });
  // Chrome can blur the disabled control after the visibility event.
  await until(() => evaluate("document.hidden && transitions.length === 1 && document.activeElement === document.body"), 'trusted hide');
  assert.ok(await evaluate("!document.querySelector('#saved-result')"));
  await client.call('Target.activateTarget', { targetId });
  await until(() => returning, 'return catalog request');
  assert.deepEqual(await evaluate('transitions'), ['hidden', 'visible']);
  const back = "document.querySelector('.finding-page-heading a')";
  // Isolate the focus guard from the separate scroll-position guard.
  if (manual) await evaluate(back + '.focus({preventScroll:true})');
  await send('Fetch.fulfillRequest', { requestId: returning, responseCode: 503, body: '' });
  await until(() => evaluate("document.querySelector('#saved-access[role=status]').textContent === '保存状況を確認できません。一覧を再取得してください。'"), 'recovery notice');
  assert.ok(await evaluate("document.querySelector('#saved-form').inert && !document.querySelector('#saved-result')"));
  assert.deepEqual(calls, [catalog, result, catalog]);
  assert.deepEqual(statuses, [200, 503]);
  if (manual) {
    assert.ok(await evaluate(back + ' === document.activeElement'));
  } else {
    const state = await evaluate(`(() => {
      const button = document.querySelector('#saved-refresh');
      const notice = document.querySelector('#saved-access');
      const visible = element => {
        const rect = element.getBoundingClientRect();
        return element.checkVisibility({ opacityProperty: true, visibilityProperty: true }) &&
          rect.width > 0 && rect.height > 0 && rect.left >= 0 && rect.right <= document.documentElement.clientWidth &&
          rect.top >= 0 && rect.bottom <= innerHeight;
      };
      return { focused: button === document.activeElement && button.matches(':focus-visible:enabled'),
        visible: visible(button) && visible(notice) && button.getBoundingClientRect().bottom <= notice.getBoundingClientRect().top,
        viewport: [innerWidth, innerHeight] };
    })()`);
    assert.deepEqual(state, { focused: true, visible: true, viewport: [320, 568] });
    await enter();
    await until(() => evaluate(ready), 'catalog restored by Enter');
    assert.ok(await evaluate("!document.querySelector('#saved-form').inert && !document.querySelector('#saved-result')"));
    assert.deepEqual(statuses, [200, 503, 200]);
    assert.deepEqual(calls, [catalog, result, catalog, catalog]);
  }
  await client.call('Target.closeTarget', { targetId });
}

try {
  const other = await client.call('Target.createTarget', { url: 'about:blank' });
  for (const personal of [true, false]) {
    for (const [pending, manual] of [[false, false], [true, false], [false, true], [true, true]]) {
      console.log({ personal, pending, manual });
      await check(other.targetId, personal, pending, manual);
    }
  }
} finally {
  await client.call('Browser.close').catch(() => chrome.kill());
  await exited;
}
