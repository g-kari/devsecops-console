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
  '--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1', '--disable-background-networking', '--disable-sync', '--no-first-run', 'about:blank',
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

async function check(other, personal, pending, manual, mode) {
  function pass() {
    const scenario = mode
      ? `width=${mode.width} theme=${mode.theme} click=${!!mode.click} failure=${!!mode.failure} wait=${mode.wait ?? 0}`
      : 'switch';
    console.log(`PASS Chrome personal=${personal} pending=${pending} manual=${manual} ${scenario}`);
  }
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
    if ((!mode || mode.failure) && path === catalog && calls.length === 3) {
      returning = requestId;
      return;
    }
    void send('Fetch.continueRequest', { requestId });
  }];
  await send('Network.enable');
  await send('Fetch.enable');
  await send('Emulation.setDeviceMetricsOverride', { width: mode?.width ?? 320, height: mode?.width === 1440 ? 900 : 568, deviceScaleFactor: 1, mobile: false });
  await send('Page.navigate', { url: origin + saved });
  await until(() => evaluate(ready), 'initial catalog');
  await evaluate(`{
    window.transitions = [];
    window.addEventListener('wheel', event => { window.wheeled = event.isTrusted; }, { passive: true });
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
  if (mode) await evaluate("document.documentElement.dataset.theme = '" + mode.theme + "'");
  await enter();
  await until(() => calls.includes(result), 'search request');
  if (pending) {
    assert.ok(await evaluate("document.querySelector('#saved-output[aria-busy=true]') !== null"));
  } else {
    await until(() => evaluate("!!document.querySelector('#saved-result')"), 'rendered result');
    await evaluate("document.querySelector('#saved-result').scrollIntoView({behavior:'instant'})");
    assert.ok(await evaluate("document.querySelector('#saved-result').getBoundingClientRect().height > 0"));
  }
  if (mode) {
    const link = "document.querySelector('#saved-result .finding-item-main h3 a')";
    const href = await evaluate(link + '.href');
    assert.ok(href.startsWith(origin + '/findings/'));
    await evaluate(link + ".scrollIntoView({behavior:'instant', block:'center'})");
    if (!mode.click) await evaluate(link + '.focus()');
    const { nodes } = await send('Accessibility.getFullAXTree');
    const node = nodes.find(n => n.role.value === 'link' && n.name.value.includes('package-browser'));
    const point = await evaluate(`(() => {
      const rect = ${link}.querySelector('.finding-subject').getBoundingClientRect();
      const note = document.querySelector('#saved-tab-hint').getBoundingClientRect();
      return [rect.x + 4, rect.y + 4, note.top, note.bottom, document.documentElement.dataset.theme];
    })()`);
    assert.ok(point[2] >= 0 && point[3] <= (mode.width === 320 ? 568 : 900), JSON.stringify(point));
    assert.equal(point[4], mode.theme);
    if (mode.click) {
      for (const type of ['mousePressed', 'mouseReleased']) {
        await send('Input.dispatchMouseEvent', { type, x: point[0], y: point[1], button: 'left', clickCount: 1 });
      }
    } else await enter();
    await until(() => evaluate('document.hidden'), 'detail tab');
    let detail;
    await until(async () => {
      detail = (await client.call('Target.getTargets')).targetInfos.find(t => t.url === href);
      return detail;
    }, 'detail URL');
    const tab = await client.call('Target.attachToTarget', { targetId: detail.targetId, flatten: true });
    await until(async () => (await client.call('Runtime.evaluate', {
      expression: "document.body?.innerText.includes('browser')", returnByValue: true
    }, tab.sessionId)).result.value, 'detail content');
    const state = `[document.activeElement.id || document.activeElement.tagName,
      ...['catalog','picker','q','name','severity'].map(k=>document.getElementById('saved-'+k).value),
      !!document.querySelector('#saved-result'), document.querySelector('#saved-access').innerText,
      document.querySelector('#saved-label').innerText]`;
    const hidden = await evaluate(state);
    await client.call('Target.closeTarget', { targetId: detail.targetId });
    assert.deepEqual(hidden.slice(1, 8), ['', '', '', '', '', false, '']);
    if (!mode.failure) {
      await until(() => evaluate("!document.hidden && !document.querySelector('#saved-form').inert"), 'normal return');
      const back = await evaluate(state);
      assert.deepEqual(calls, [catalog, result, catalog]);
      const picker = personal ? 'saved-catalog' : 'saved-picker';
      const button = personal ? 'saved-open' : 'saved-recall';
      assert.deepEqual(back.slice(0, 7), [picker, '', '', '', '', '', false]);
      assert.deepEqual(await evaluate('transitions'), ['hidden', 'visible']);
      assert.deepEqual(statuses, [200, 200]);
      const notice = await evaluate(`(() => {
        const field = document.activeElement;
        const hint = document.getElementById(field.getAttribute('aria-describedby'));
        return [field.getBoundingClientRect().top >= 0, hint.getBoundingClientRect().bottom <= innerHeight, hint.innerText];
      })()`);
      assert.deepEqual(notice.slice(0, 2), [true, true]);
      assert.ok(notice[2].includes(personal ? '自分の検索を実行' : '保存条件で再検索'));
      assert.match(node.description.value, /別タブ.*非表示.*結果/);
      async function press(key, windowsVirtualKeyCode) {
        for (const type of ['rawKeyDown', 'keyUp']) {
          await send('Input.dispatchKeyEvent', { type, key, code: key, windowsVirtualKeyCode });
        }
      }
      await press('ArrowDown', 40);
      await until(() => evaluate("!document.getElementById('" + button + "').disabled"), 'selection');
      if (personal) await press('Tab', 9); // Skip the editable name.
      await press('Tab', 9);
      assert.equal(await evaluate('document.activeElement.id'), button);
      assert.equal(await evaluate('document.activeElement.ariaLabel'), personal ? '自分の検索を実行（初動確認）' : '保存条件で再検索（temporary）');
      await enter();
      await until(() => evaluate("!!document.querySelector('#saved-result .finding-item-main h3 a')"), 'manual search');
      assert.equal(await evaluate(link + '.href'), href);
      await client.call('Target.closeTarget', { targetId });
      pass();
      return;
    }
  } else {
    await client.call('Target.activateTarget', { targetId: other });
    // Chrome can blur the disabled control after the visibility event.
    await until(() => evaluate("document.hidden && transitions.length === 1 && document.activeElement === document.body"), 'trusted hide');
    assert.ok(await evaluate("!document.querySelector('#saved-result')"));
    await client.call('Target.activateTarget', { targetId });
  }
  await until(() => returning, 'return catalog request');
  assert.deepEqual(await evaluate('transitions'), ['hidden', 'visible']);
  const back = "document.querySelector('.finding-page-heading a')";
  if (mode?.wait) await delay(mode.wait);
  if (manual === 'wheel') {
    await send('Input.dispatchMouseEvent', { type: 'mouseWheel', x: 120, y: 220, deltaX: 0, deltaY: -160 });
    await until(() => evaluate('window.wheeled'), 'trusted wheel');
  } else if (manual) {
    // Isolate the focus guard from the separate scroll-position guard.
    await evaluate(back + '.focus({preventScroll:true})');
  }
  await send('Fetch.fulfillRequest', { requestId: returning, responseCode: 503, body: '' });
  await until(() => evaluate("document.querySelector('#saved-access[role=status]').textContent === '保存状況を確認できません。一覧を再取得してください。'"), 'recovery notice');
  assert.ok(await evaluate("document.querySelector('#saved-form').inert && !document.querySelector('#saved-result')"));
  assert.deepEqual(calls, [catalog, result, catalog]);
  assert.deepEqual(statuses, [200, 503]);
  if (manual === 'wheel') {
    assert.ok(await evaluate("document.activeElement === document.body"));
  } else if (manual) {
    assert.ok(await evaluate(back + ' === document.activeElement'));
  } else {
    if (mode?.click) {
      // Mouse activation can suppress :focus-visible even after focus moves to recovery.
      const outline = await evaluate(`(() => {
        const style = getComputedStyle(document.querySelector('#saved-refresh'));
        return [style.outlineStyle, style.outlineWidth, style.outlineOffset];
      })()`);
      assert.deepEqual(outline, ['solid', '3px', '2px']);
    }
    const state = await evaluate(`(() => {
      const button = document.querySelector('#saved-refresh');
      const notice = document.querySelector('#saved-access');
      const visible = element => {
        const rect = element.getBoundingClientRect();
        return element.checkVisibility({ opacityProperty: true, visibilityProperty: true }) &&
          rect.width > 0 && rect.height > 0 && rect.left >= 0 && rect.right <= document.documentElement.clientWidth &&
          rect.top >= 0 && rect.bottom <= innerHeight;
      };
      return { focused: button === document.activeElement && button.matches(':enabled') &&
          (${!!mode?.click} || button.matches(':focus-visible')),
        visible: visible(button) && visible(notice) && button.getBoundingClientRect().bottom <= notice.getBoundingClientRect().top,
        viewport: [innerWidth, innerHeight] };
    })()`);
    assert.deepEqual(state, { focused: true, visible: true, viewport: mode?.width === 1440 ? [1440, 900] : [320, 568] });
    await enter();
    await until(() => evaluate(ready), 'catalog restored by Enter');
    assert.ok(await evaluate("!document.querySelector('#saved-form').inert && !document.querySelector('#saved-result')"));
    assert.deepEqual(statuses, [200, 503, 200]);
    assert.deepEqual(calls, [catalog, result, catalog, catalog]);
  }
  await client.call('Target.closeTarget', { targetId });
  pass();
}

try {
  const other = await client.call('Target.createTarget', { url: 'about:blank' });
  for (const personal of [true, false]) {
    for (const width of [320, 1440]) for (const theme of ['light', 'dark']) for (const click of [false, true]) {
      await check(other.targetId, personal, false, false, { width, theme, click });
    }
    for (const width of [320, 1440]) for (const theme of ['light', 'dark']) {
      for (const manual of [false, true, 'wheel']) {
        const mode = { width, theme, failure: true, click: true, wait: 100 };
        await check(other.targetId, personal, false, manual, mode);
      }
      for (const [manual, wait] of [[false, 0], [false, 100], [true, 100], ['wheel', 100]]) {
        const mode = { width, theme, failure: true, wait };
        await check(other.targetId, personal, false, manual, mode);
      }
    }
    for (const [pending, manual] of [[false, false], [true, false], [false, true], [true, true]]) {
      await check(other.targetId, personal, pending, manual);
    }
  }
} finally {
  await client.call('Browser.close').catch(() => chrome.kill());
  await exited;
}
