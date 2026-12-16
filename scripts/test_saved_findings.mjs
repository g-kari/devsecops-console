import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { runInNewContext } from 'node:vm';

const source = readFileSync(new URL('../internal/web/static/saved_findings.js', import.meta.url), 'utf8');

test('one temporary saved search, fresh results, cancellation, and navigation reset', async () => {
  const controls = new Map();
  const defaults = { view: 'list', limit: '50' };
  const field = name => {
    if (!controls.has(name)) controls.set(name, {
      value: defaults[name] ?? '', validity: { valid: true }, labels: [{ textContent: name }],
      focus() {}, setAttribute() {}, removeAttribute() {},
      addEventListener(type, fn) { this[type] = fn; },
      replaceChildren(value) { this.child = value; },
      reset() { for (const [key, control] of controls) control.value = defaults[key] ?? ''; },
    });
    return controls.get(name);
  };
  const page = field('window');
  const requests = [];
  const document = { getElementById: id => field(id.slice(6)) };
  class DOMParser {
    parseFromString(id) {
      return { getElementById: () => ({ id, querySelectorAll: () => [] }) };
    }
  }
  function fetch(url, options) {
    assert.equal(url, '/findings/saved/results');
    assert.equal(options.cache, 'no-store');
    const pending = Promise.withResolvers();
    const values = new URLSearchParams(options.headers['X-Finding-Search']);
    requests.push({ ...pending, values });
    return pending.promise;
  }
  async function finish(index, status = 200) {
    requests[index].resolve({ ok: status === 200, status, text: async () => index });
    await new Promise(resolve => setImmediate(resolve));
  }
  runInNewContext(source, { window: page, document, DOMParser, fetch, AbortController, URLSearchParams });
  field('save').click();
  field('q').value = 'token:example';
  field('save').click();
  assert.equal(requests.length, 0);
  field('q').value = 'one';
  field('save').click();
  await finish(0);
  field('reset').click();
  field('recall').click();
  assert.equal(requests[1].values.get('q'), 'one');
  await finish(1);
  assert.equal(field('output').child.id, 1);
  field('q').value = 'two';
  field('save').click();
  await finish(2);
  field('q').value = 'invalid';
  field('save').click();
  await finish(3, 400);
  field('recall').click();
  assert.equal(requests[4].values.get('q'), 'two');
  field('clear').click();
  await finish(4);
  assert.equal(field('output').child, undefined);
  assert.equal(field('recall').disabled, true);
  field('save').click();
  await finish(5);
  page.pagehide();
  page.pageshow();
  assert.equal(field('recall').disabled, true);
  assert.equal(field('q').value, '');
});
