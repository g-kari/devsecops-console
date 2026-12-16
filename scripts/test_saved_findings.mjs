import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { runInNewContext } from 'node:vm';

const source = readFileSync(new URL('../internal/web/static/saved_findings.js', import.meta.url), 'utf8');

test('named temporary searches support independent overwrite, recall, deletion and navigation reset', async () => {
  const controls = new Map();
  const defaults = { view: 'list', limit: '50' };
  const field = name => {
    if (!controls.has(name)) controls.set(name, {
      value: defaults[name] ?? '', validity: { valid: true }, labels: [{ textContent: name }],
      focus() {}, setAttribute() {}, removeAttribute() {},
      addEventListener(type, fn) { this[type] = fn; },
      replaceChildren(...items) { this.items = items; this.child = items[0]; },
      reset() { for (const [key, control] of controls) control.value = defaults[key] ?? ''; },
    });
    return controls.get(name);
  };
  const page = field('window');
  const requests = [];
  const document = { createElement: () => ({}), getElementById: id => field(id.slice(6)) };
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
    assert.equal(options.headers['X-Finding-Search'].includes('local-only'), false);
    requests.push({ ...pending, values });
    return pending.promise;
  }
  async function finish(index, status = 200) {
    requests[index].resolve({ ok: status === 200, status, text: async () => index });
    await new Promise(resolve => setImmediate(resolve));
  }
  runInNewContext(source, { window: page, document, DOMParser, fetch, AbortController, URLSearchParams });
  const picker = field('picker');
  const select = value => {
    assert.equal(picker.items.some(option => option.value === value), true);
    picker.value = value;
    picker.change();
  };
  field('save').click();
  field('q').value = 'one';
  field('save').click();
  field('name').value = 'token:example';
  field('save').click();
  field('name').value = ' local-only A ';
  field('q').value = 'token:example';
  field('save').click();
  assert.equal(requests.length, 0);
  field('q').value = 'one';
  field('save').click();
  await finish(0);
  assert.equal(picker.value, 'local-only A');
  field('name').value = 'local-only B';
  field('name').input();
  assert.equal(field('save').textContent, '条件を一時保存');
  field('q').value = 'two';
  field('view').value = 'asset';
  field('save').click();
  await finish(1);
  assert.equal(picker.items.length, 3);
  field('reset').click();
  assert.equal(field('q').value, '');
  assert.equal(field('recall').disabled, true);
  field('name').value = 'local-only A';
  field('q').value = 'separate';
  field('save').click();
  assert.equal(requests.length, 2);
  field('form').submit({ preventDefault() {} });
  await finish(2);
  assert.equal(requests[2].values.get('q'), 'separate');
  select('local-only A');
  assert.equal(field('q').value, 'one');
  assert.equal(field('view').value, 'list');
  assert.equal(field('save').textContent, '保存条件を上書き');
  field('recall').click();
  assert.equal(requests[3].values.get('q'), 'one');
  await finish(3);
  assert.equal(field('output').child.id, 3);
  field('q').value = 'updated';
  field('save').click();
  await finish(4);
  assert.equal(picker.items.length, 3);
  field('q').value = 'invalid';
  field('save').click();
  await finish(5, 400);
  field('recall').click();
  assert.equal(requests[6].values.get('q'), 'updated');
  select('local-only B');
  await finish(6);
  assert.equal(field('output').child, undefined);
  assert.equal(field('view').value, 'asset');
  field('recall').click();
  assert.equal(requests[7].values.get('q'), 'two');
  field('clear').click();
  await finish(7);
  assert.equal(field('output').child, undefined);
  assert.equal(picker.items.length, 2);
  assert.equal(field('recall').disabled, true);
  select('local-only A');
  assert.equal(field('q').value, 'updated');
  page.pagehide();
  assert.equal(picker.items.length, 1);
  page.pageshow();
  assert.equal(field('recall').disabled, true);
  assert.equal(field('name').value, '');
  assert.equal(field('q').value, '');
});
