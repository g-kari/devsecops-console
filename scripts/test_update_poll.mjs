import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { setImmediate } from 'node:timers/promises';
import vm from 'node:vm';

const template = readFileSync(new URL('../internal/web/templates/updates.html', import.meta.url), 'utf8');
const marker = '<script id="update-poll-script">';
const start = template.indexOf(marker);
assert.notEqual(start, -1, 'missing update polling script');
assert.equal(template.lastIndexOf(marker), start, 'duplicate update polling script');
const end = template.indexOf('</script>', start + marker.length);
assert.ok(end > start + marker.length, 'missing update polling script body or end tag');
const script = template.slice(start + marker.length, end);

function fixture() {
  const timers = new Map();
  const requests = [];
  const toggle = { addEventListener(event, fn) { this[event] = fn; } };
  const error = {};
  const state = {
    textContent: 'previous',
    contains: () => false,
    replaceWith(next) { this.textContent = next.textContent; },
  };
  const elements = { 'update-auto': toggle, 'update-error': error, 'update-state': state, 'update-toggle': {} };
  const window = { addEventListener(event, fn) { this[event] = fn; } };
  vm.runInNewContext(script, {
    document: { getElementById: id => elements[id] }, window, AbortController,
    DOMParser: class {
      parseFromString(textContent) { return { getElementById: () => ({ textContent }) }; }
    },
    fetch: (_, { signal }) => new Promise(resolve => requests.push({ signal, resolve })),
    setTimeout(fn, delay) { timers.set(fn, delay); return fn; },
    clearTimeout(fn) { timers.delete(fn); },
  });
  function change(checked) { toggle.checked = checked; toggle.change(); }
  change(true);
  return { timers, requests, toggle, error, state, change, window };
}

for (const stage of ['headers', 'body']) {
  test('timeout waiting for ' + stage + ' preserves state and allows restart', async () => {
    const { timers, requests, toggle, error, state, change } = fixture();
    const old = requests[0];
    let finish = () => old.resolve({ ok: true, text: () => 'late' });
    if (stage === 'body') {
      old.resolve({ ok: true, text: () => new Promise(resolve => { finish = () => resolve('late'); }) });
      await setImmediate();
    }
    assert.deepEqual([...timers.values()], [15000]);
    const [expire] = timers.keys();
    timers.delete(expire);
    expire();
    assert.equal(old.signal.aborted, true);
    assert.equal(toggle.checked, false);
    assert.match(error.textContent, /再開/);
    assert.equal(state.textContent, 'previous');
    change(true);
    requests[1].resolve({ ok: true, text: () => 'current' });
    await setImmediate();
    finish();
    await setImmediate();
    assert.equal(state.textContent, 'current');
    assert.equal(error.textContent, '');
    assert.deepEqual([...timers.values()], [5000]);
  });
}

test('manual stop and pagehide cancel silently', () => {
  const { timers, requests, change, window, error } = fixture();
  change(false);
  assert.equal(requests[0].signal.aborted, true);
  assert.equal(timers.size, 0);
  change(true);
  window.pagehide();
  assert.equal(requests[1].signal.aborted, true);
  assert.equal(timers.size, 0);
  assert.equal(error.textContent, '');
});
