import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { runInNewContext } from 'node:vm';

const source = readFileSync(new URL('../internal/web/static/saved_findings.js', import.meta.url), 'utf8');

function syntheticPage() {
  const controls = new Map();
  const defaults = { view: 'list', limit: '50' };
  const field = name => {
    if (!controls.has(name)) controls.set(name, {
      value: defaults[name] ?? '', validity: { valid: true }, labels: [{ textContent: name }],
      focus() {}, setAttribute() {}, removeAttribute() {},
      addEventListener(type, fn) { this[type] = fn; },
      replaceChildren(...items) { this.items = items; this.child = items[0]; },
      reset() {
        for (const [key, control] of controls) {
          if (!['catalog', 'title', 'picker'].includes(key)) control.value = defaults[key] ?? '';
        }
      },
    });
    return controls.get(name);
  };
  const page = field('window');
  const document = { createElement: () => ({}), getElementById: id => field(id.slice(6)) };
  class DOMParser {
    parseFromString(id) {
      return { getElementById: () => ({ id, querySelectorAll: () => [] }) };
    }
  }
  const start = fetch => runInNewContext(source, { window: page, document, DOMParser, fetch, AbortController, URLSearchParams });
  return { field, page, start };
}

test('named temporary searches support independent overwrite, recall, deletion and navigation reset', async () => {
  const { field, page, start } = syntheticPage();
  const requests = [];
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
  start(fetch);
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

test('private history reloads the current owner and revision without serializing names or filters', async () => {
  const flush = () => new Promise(resolve => setImmediate(resolve));
  const history = [null];
  let position = 0;
  const runs = [];
  const writes = [];
  let token = 0;
  let records = [{ id: 'a', name: '初動確認', revision: 1, version: 'v1', conditions: 'severity=high&limit=1' },
    { id: 'b', name: '担当確認', revision: 2, version: 'v1', conditions: 'assignment=assigned&limit=50' }];
  let denied = false;
  let conflict = false;
  let delay;
  async function fetch(url, options) {
    assert.equal(options.cache, 'no-store');
    assert.equal(options.redirect, 'error');
    assert.equal(options.mode, 'same-origin');
    assert.ok(!url.includes('?') && !url.includes('#'));
    if (url === '/findings/saved/private') {
      if (denied) return { ok: false, status: 403 };
      return { ok: true, json: async () => ({ items: structuredClone(records), csrf_token: String(++token) }) };
    }
    if (url === '/settings/finding-searches') {
      assert.equal(options.method, 'POST');
      const command = Object.fromEntries(options.body);
      assert.equal(command.csrf_token, String(token));
      writes.push(command);
      if (conflict) return { ok: false, status: 409 };
      if (command.action === 'delete') {
        records = records.filter(item => item.id !== command.id);
        return { ok: true, json: async () => ({ id: command.id, revision: 0 }) };
      }
      const entry = { id: command.id || 'c', revision: Number(command.revision) + 1,
        name: command.name, version: command.version, conditions: command.conditions };
      records = [...records.filter(item => item.id !== entry.id), entry];
      return { ok: true, json: async () => entry };
    }
    assert.equal(url, '/findings/saved/private/results');
    const values = Object.fromEntries(new URLSearchParams(options.headers['X-Finding-Search']));
    assert.deepEqual(Object.keys(values).sort(), ['id', 'offset', 'revision']);
    runs.push(values);
    if (delay) return delay.promise;
    if (denied) return { ok: false, status: 403 };
    return { ok: true, status: 200, text: async () => values.id + ':' + values.offset };
  }
  function openPage() {
    const { field, page, start } = syntheticPage();
    page.history = {
      get state() { return history[position]; },
      pushState(state, ...args) {
        assert.deepEqual(args, ['']);
        history.splice(++position, history.length, structuredClone(state));
      },
      replaceState(state) { history[position] = state; },
    };
    field('private').dataset = { version: 'v1' };
    field('sources').options = [{ value: 'cyclonedx' }];
    field('environments').options = [{ value: 'prod' }];
    start(fetch);
    page.pageshow();
    return { field, page };
  }
  let { field, page } = openPage();
  await flush();
  function run(id) {
    field('catalog').value = id;
    field('catalog').change();
    field('open').click();
  }
  function go(delta) {
    position += delta;
    page.popstate({ state: history[position] });
    return flush();
  }
  run('a');
  await flush();
  field('output').click({ target: { closest: () => ({ dataset: { offset: '1' } }) } });
  await flush();
  run('b');
  await flush();
  assert.deepEqual(history, [null, { search: 'a', offset: 0 }, { search: 'a', offset: 1 }, { search: 'b', offset: 0 }]);
  records[0].conditions = 'severity=low&limit=1';
  records[0].revision++;
  await go(-1);
  assert.equal(field('severity').value, 'low');
  assert.deepEqual(runs.at(-1), { id: 'a', revision: '2', offset: '1' });
  assert.equal(field('output').child.id, 'a:1');
  await go(1);
  assert.equal(field('assignment').value, 'assigned');
  assert.equal(field('severity').value, '');
  assert.equal(history.length, 4);
  page.pagehide();
  assert.equal(field('output').child, undefined);
  assert.equal(field('catalog').items.length, 0);
  ({ field, page } = openPage());
  await flush();
  assert.equal(field('output').child.id, 'b:0');
  assert.equal(history.length, 4);
  field('reset').click();
  field('title').value = '調査中';
  field('name').value = 'local-only';
  field('priority').value = 'today';
  field('q').value = 'raw';
  field('write').click();
  assert.equal(writes.length, 0);
  field('q').value = '';
  field('environment').value = 'prod';
  field('source').value = 'unlisted';
  field('write').click();
  assert.equal(writes.length, 0);
  field('source').value = 'cyclonedx';
  field('write').click();
  await flush();
  assert.equal(writes[0].version, 'v1');
  assert.equal(writes[0].action, 'create');
  assert.equal(new URLSearchParams(writes[0].conditions).get('source'), 'cyclonedx');
  assert.equal(new URLSearchParams(writes[0].conditions).get('environment'), 'prod');
  assert.ok(!JSON.stringify(writes).includes('local-only'));
  assert.equal(field('output').child.id, 'c:0');
  field('priority').value = 'planned';
  field('write').click();
  await flush();
  assert.equal(writes[1].revision, '1');
  assert.equal(writes[1].action, 'update');
  assert.equal(field('priority').value, 'planned');
  conflict = true;
  field('write').click();
  await flush();
  assert.match(field('access').textContent, /最新の一覧/);
  assert.equal(field('output').child, undefined);
  conflict = false;
  run('c');
  await flush();
  field('delete').click();
  await flush();
  assert.equal(writes.at(-1).action, 'delete');
  assert.equal(page.history.state, null);
  const count = runs.length;
  await go(-1);
  assert.equal(runs.length, count);
  assert.equal(field('output').child, undefined);
  assert.match(field('message').textContent, /利用できません/);
  // A late result must not restore the previous user's content on navigation.
  delay = Promise.withResolvers();
  run('b');
  denied = true;
  await go(-1);
  delay.resolve({ ok: true, status: 200, text: async () => 'old-owner' });
  await flush();
  assert.equal(field('catalog').items.length, 0);
  assert.equal(field('output').child, undefined);
  assert.equal(field('assignment').value, '');
  assert.equal(field('write').disabled, true);
});
