import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { runInNewContext } from 'node:vm';

const source = readFileSync(new URL('../internal/web/static/saved_findings.js', import.meta.url), 'utf8');

function syntheticPage(width = 1366) {
  const controls = new Map();
  const defaults = { view: 'list', limit: '50' };
  const labels = { recall: '保存条件で再検索', clear: '保存条件を削除', open: '自分の検索を実行', delete: '本人用の検索を削除' };
  const field = name => {
    if (!controls.has(name)) controls.set(name, {
      textContent: labels[name],
      value: defaults[name] ?? '', validity: { valid: true }, labels: [{ textContent: name }],
      focus() { document.activeElement = this; }, setAttribute() {}, removeAttribute() {},
      getBoundingClientRect() { return { top: 20, bottom: 64 }; },
      addEventListener(type, fn) { this[type] = fn; },
      replaceChildren(...items) { this.lastElementChild = items.at(-1); this.items = items; this.child = items[0]; },
      reset() {
        for (const [key, control] of controls) {
          if (!['catalog', 'title', 'picker'].includes(key)) control.value = defaults[key] ?? '';
        }
      },
    });
    return controls.get(name);
  };
  const page = field('window');
  field('access').scrollIntoView = () => {};
  page.innerWidth = width;
  page.innerHeight = 900;
  page.scrollY = 0;
  page.scrollTo = () => {};
  const document = Object.assign(field('document'), {
    createElement: () => ({ dataset: {} }),
    // The link-free result below has no detail-tab hint.
    getElementById: id => id === 'saved-tab-hint' ? null : field(id.slice(6)),
  });
  class DOMParser {
    parseFromString(id) {
      return { getElementById: () => ({ id, querySelectorAll: () => [] }) };
    }
  }
  const start = fetch => runInNewContext(source, { window: page, document, DOMParser, fetch, AbortController, URLSearchParams });
  return { field, page, start };
}

test('Tab from the skip link reveals a partially clipped brand ring only on keyboard focus', () => {
  const { field, page, start } = syntheticPage(320);
  page.innerHeight = 568;
  start();
  const brand = field('brand');
  const scrolls = [];
  brand.scrollIntoView = options => scrolls.push([options.block, options.behavior]);
  function focus(top, keyboard = true) {
    brand.matches = selector => keyboard && selector === '.finding-brand:focus-visible';
    brand.getBoundingClientRect = () => ({ top, bottom: top + 44 });
    field('document').focusin?.({ target: brand });
  }
  focus(-16, false);
  focus(6);
  focus(-917);
  assert.deepEqual(scrolls, []);
  focus(-16);
  assert.deepEqual(scrolls, [['center', 'instant']]);
});

test('keyboard rerun shows the focus ring and selected name before Enter', () => {
  const { field, page, start } = syntheticPage(320);
  page.innerHeight = 800;
  start();
  const button = field('recall');
  const scrolls = [];
  button.scrollIntoView = options => scrolls.push([options.behavior, options.block]);
  function tab(top, bottom, labelBottom, keyboard = true) {
    button.matches = selector => keyboard && selector === ':focus-visible';
    button.getBoundingClientRect = () => ({ top, bottom });
    field('label').getBoundingClientRect = () => ({ top: bottom + 12, bottom: labelBottom });
    button.focusin?.({ target: button });
  }
  // The button can already be fully visible while the final glyph is below the fold.
  tab(700, 744, 870);
  assert.deepEqual(scrolls, [['instant', 'center']]);
  tab(350, 394, 520);
  tab(700, 744, 870, false);
  assert.equal(scrolls.length, 1);
  tab(2, 46, 172);
  assert.equal(scrolls.length, 2);
});

test('Tab reveals the distinguishing suffix of a wrapped saved asset link', () => {
  const { field, page, start } = syntheticPage(1440);
  page.innerHeight = 900;
  start();
  const target = field('asset');
  target.focus();
  const scrolls = [];
  target.scrollIntoView = options => scrolls.push([options.block, options.inline]);
  const focus = (top, bottom, keyboard = true) => {
    target.matches = selector => keyboard && selector === '.finding-asset-link:focus-visible';
    target.getBoundingClientRect = () => ({ top, bottom });
    field('output').focusin({ target });
    assert.equal(field('document').activeElement, target);
  };
  focus(847, 996); // Firefox leaves the last line below the viewport.
  assert.deepEqual(scrolls, [['nearest', 'nearest']]);
  focus(600, 749);
  focus(847, 996, false);
  assert.equal(scrolls.length, 1);
});

test('keyboard focus reveals clipped saved finding identifiers without moving visible results', () => {
  const { field, page, start } = syntheticPage(375);
  page.innerHeight = 844;
  start();
  const scrolls = [];
  const target = field('detail');
  target.focus();
  const focus = (top, bottom, keyboard = true) => {
    target.matches = selector => keyboard && selector === '.finding-item-main h3 a:focus-visible';
    target.querySelector = selector => selector === '.finding-subject' && {
      getBoundingClientRect: () => ({ top, bottom }),
    };
    target.scrollIntoView = options => scrolls.push(options.block);
    field('output').focusin?.({ target });
    assert.equal(field('document').activeElement, target);
  };
  focus(775, 964); // Wrapped package pushes the distinguishing CVE below the viewport.
  focus(-40, 120);
  assert.deepEqual(scrolls, ['nearest', 'nearest']);
  focus(733, 788); // Only guidance is clipped.
  focus(775, 964, false);
  assert.equal(scrolls.length, 2);
});

for (const moveAway of [false, true]) {
  test('pagination respects focus while waiting, moved away: ' + moveAway, async () => {
    const { field, start } = syntheticPage();
    const request = Promise.withResolvers();
    start(() => request.promise);
    field('output').click({ target: { closest: () => ({ dataset: { offset: '50' } }) } });
    const waiting = field('document').activeElement;
    if (moveAway) field('q').focus();
    request.resolve({ ok: true, status: 200, text: async () => 'second page' });
    await new Promise(resolve => setImmediate(resolve));
    assert.equal(field('output').child.id, 'second page');
    assert.equal(field('document').activeElement, field(moveAway ? 'q' : 'heading'));
    assert.equal(waiting, field('message'));
  });
}

test('editing only the temporary name preserves searches but cancels an unfinished save', async () => {
  const { field, start } = syntheticPage();
  const requests = [];
  start((url, options) => {
    const request = Promise.withResolvers();
    requests.push({ ...request, signal: options.signal });
    return request.promise;
  });
  const edit = value => {
    field('name').value = value;
    field('name').input();
    field('form').input({ target: field('name') });
  };
  async function finish(index) {
    requests[index].resolve({ ok: true, status: 200, text: async () => index });
    await new Promise(resolve => setImmediate(resolve));
  }
  field('q').value = 'example';
  field('form').submit({ preventDefault() {} });
  edit('first');
  assert.equal(requests[0].signal.aborted, false);
  await finish(0);
  edit('second');
  assert.equal(field('output').child.id, 0);
  field('output').click({ target: { closest: () => ({ dataset: { offset: '50' } }) } });
  edit('third');
  await finish(1);
  assert.equal(field('output').child.id, 1);
  field('form').input({ target: field('q') });
  assert.equal(field('output').child, undefined);
  field('save').click();
  edit('fourth');
  assert.equal(requests[2].signal.aborted, true);
  await finish(2);
  assert.equal(field('name').value, 'fourth');
  assert.equal(field('picker').value, '');
  assert.equal(field('output').child, undefined);
  assert.equal(requests.length, 3);
});

for (const remaining of [true, false]) {
  test('temporary deletion keeps completed results and focuses ' + (remaining ? 'picker' : 'query'), async () => {
    const { field, start } = syntheticPage();
    start(async () => ({ ok: true, status: 200, text: async () => 'results' }));
    for (const key of remaining ? ['first', 'second'] : ['second']) {
      field('name').value = key;
      field('q').value = key;
      await field('save').click();
    }
    const result = field('output').child;
    assert.equal(result.id, 'results');
    field('clear').focus();
    field('clear').click();
    assert.equal(field('output').child, result);
    assert.equal(field('q').value, 'second');
    assert.equal(field('document').activeElement, field(remaining ? 'picker' : 'q'));
    assert.equal(field('picker').disabled, !remaining);
    assert.equal(field('picker').value, '');
    assert.equal(field('name').value, '');
    assert.equal(field('clear').disabled, true);
    assert.equal(field('clear').ariaLabel, null);
    assert.equal(field('label').textContent, '一時保存を削除しました。入力はそのままです。\nsecond\n' +
      (remaining ? 'この画面に1件保存中です。\nfirst' : '保存した条件はありません。'));
    if (remaining) {
      field('picker').value = 'first';
      await field('picker').change();
      assert.equal(field('q').value, 'first');
      assert.equal(field('clear').ariaLabel, '保存条件を削除（first）');
      assert.equal(field('output').child, undefined);
    }
    field('window').pagehide();
    assert.equal(field('label').textContent, '保存した条件はありません。');
  });
}

function contextHeaders(value = 'a'.repeat(64)) {
  return { get: key => key === 'X-Finding-Context' ? value : null };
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
  assert.equal(field('save').ariaLabel, null);
  assert.equal(field('clear').ariaLabel, '保存条件を削除（local-only A）');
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
  assert.equal(field('save').ariaLabel, '保存条件を上書き（local-only A）');
  assert.equal(field('recall').ariaLabel, '保存条件で再検索（local-only A）');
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
  assert.equal(field('clear').ariaLabel, '保存条件を削除（local-only B）');
  field('clear').click();
  assert.equal(field('clear').ariaLabel, null);
  assert.equal(field('recall').ariaLabel, null);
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
      return { ok: true, headers: contextHeaders(), json: async () => ({ items: structuredClone(records), csrf_token: String(++token) }) };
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
    return { ok: true, status: 200, headers: contextHeaders(), text: async () => values.id + ':' + values.offset };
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
  assert.equal(field('open').ariaLabel, '自分の検索を実行（初動確認）');
  await flush();
  field('output').click({ target: { closest: () => ({ dataset: { offset: '1' } }) } });
  await flush();
  run('b');
  assert.equal(field('delete').ariaLabel, '本人用の検索を削除（担当確認）');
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
  field('title').value = '期限の確認';
  assert.equal(field('write').ariaLabel, '本人用の条件を更新（調査中）');
  field('priority').value = 'planned';
  field('write').click();
  await flush();
  assert.equal(writes[1].revision, '1');
  assert.equal(writes[1].action, 'update');
  assert.equal(field('delete').ariaLabel, '本人用の検索を削除（期限の確認）');
  assert.equal(field('priority').value, 'planned');
  conflict = true;
  field('write').click();
  await flush();
  assert.match(field('access').textContent, /最新の一覧/);
  assert.equal(field('output').child, undefined);
  conflict = false;
  run('c');
  await flush();
  field('title').value = '初動確認';
  assert.equal(field('delete').ariaLabel, '本人用の検索を削除（期限の確認）');
  field('delete').click();
  await flush();
  assert.equal(field('delete').ariaLabel, null);
  assert.equal(writes.at(-1).id, 'c');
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

const settle = () => new Promise(resolve => setImmediate(resolve));

for (const [scenario, target] of [['saved', 'catalog'], ['failed', 'refresh'], ['moved', 'back']]) {
  test('private update respects keyboard focus: ' + scenario, async () => {
    const server = mockSession();
    const { field, selectPrivate } = await openSyntheticTab(server, 390);
    selectPrivate();
    field('severity').value = 'low';
    server.delayed = Promise.withResolvers();
    field('write').focus();
    field('write').click();
    assert.equal(field('document').activeElement === field('access'), true);
    if (scenario === 'moved') field('back').focus();
    await settle();
    assert.equal(field('document').activeElement === field(scenario === 'moved' ? 'back' : 'access'), true);
    const item = { id: 'one', name: '初動確認', conditions: 'severity=low', revision: 2 };
    server.delayed.resolve(scenario === 'failed' ? { ok: false, status: 500 } : {
      ok: true, headers: contextHeaders(server.context), json: async () => ({ items: [item], csrf_token: server.token }),
    });
    await settle();
    assert.equal(server.writes[0].action, 'update');
    assert.equal(field('document').activeElement === field(target), true);
    if (scenario === 'saved') {
      assert.equal(field('output').child?.id, 'result');
      assert.equal(field('access').textContent, '本人用に保存しました。');
    }
  });
}

for (const [scenario, target] of [
  ['clipped', 'catalog'], ['above', 'catalog'], ['wheel', 'access'],
  ['remaining', 'catalog'], ['last', 'refresh'], ['failed', 'refresh'], ['moved', 'back'],
]) {
  test('private delete respects keyboard focus: ' + scenario, async () => {
    const post = Promise.withResolvers();
    const item = { id: 'one', name: '初動確認', conditions: 'severity=high', revision: 1 };
    let items = [item, { ...item, id: 'two', name: '担当確認' }];
    if (scenario === 'last') items.pop();
    const fetch = (url, options) => options.method === 'POST' ? post.promise : {
      ok: true, headers: contextHeaders(), json: async () => ({ items, csrf_token: 'once' }),
    };
    const { field, page, selectPrivate } = await openSyntheticTab({ fetch }, 390);
    page.innerHeight = 568;
    const scrolls = [];
    page.scrollBy = options => scrolls.push([options.top, options.behavior]);
    field('catalog').getBoundingClientRect = () => ({ top: scenario === 'above' ? -137 : 262 });
    field('access').getBoundingClientRect = () => ({ bottom: scenario === 'remaining' ? 560 : 590 });
    selectPrivate();
    field('delete').focus();
    field('delete').click();
    assert.equal(field('document').activeElement === field('access'), true);
    if (scenario === 'moved') field('back').focus();
    if (scenario === 'wheel') {
      page.wheel?.();
      page.scrollY = 126;
      page.scrollTo = options => { page.scrollY = options.top; };
      const replace = field('catalog').replaceChildren;
      field('catalog').replaceChildren = function (...options) {
        replace.apply(this, options);
        page.scrollY = 181; // Browser scroll anchoring as the draft expands.
      };
    }
    if (scenario !== 'failed') items = items.slice(1);
    post.resolve(scenario === 'failed' ? { ok: false, status: 500 } :
      { ok: true, json: async () => ({ id: 'one', revision: 0 }) });
    await settle();
    const shift = { clipped: 22, above: -142 }[scenario];
    if (scenario === 'wheel') assert.equal(page.scrollY, 126);
    assert.deepEqual(scrolls, shift ? [[shift, 'instant']] : []);
    assert.equal(field('document').activeElement === field(target), true);
  });
}

for (const action of ['name', 'q', 'search', 'hidden']) {
  test('temporary deletion notice expires on ' + action, async () => {
    const { field, page, saveLocal } = await openSyntheticTab(mockSession(), 320);
    await saveLocal();
    const scrolls = [];
    page.scrollY = 500;
    page.scrollTo = ({ top, behavior }) => scrolls.push([top, behavior]);
    field('clear').click();
    assert.match(field('label').textContent, /local-only-name/);
    if (action === 'hidden') {
      field('document').hidden = true;
      field('document').visibilitychange();
    } else if (action === 'search') {
      field('form').submit({ preventDefault() {} });
      assert.equal(field('message').textContent, '検索中です。');
      await settle();
      assert.ok(field('output').child);
    } else {
      field(action).value = 'next';
      field('form').input({ target: field(action) });
      assert.equal(field(action).value, 'next');
      assert.equal(field('message').textContent, '');
    }
    assert.equal(field('label').textContent, '保存した条件はありません。');
    assert.deepEqual(scrolls, [[500, 'instant']]);
  });
}

test('deleting a temporary search keeps a different draft name', async () => {
  const { field, start } = syntheticPage();
  start(async () => ({ ok: true, status: 200, text: async () => 'results' }));
  field('name').value = 'saved';
  field('q').value = 'term';
  await field('save').click();
  field('name').value = ' new name ';
  field('clear').click();
  assert.equal(field('picker').disabled, true);
  assert.equal(field('name').value, ' new name ');
  assert.equal(field('q').value, 'term');
  field('document').hidden = true;
  field('document').visibilitychange();
  assert.equal(field('label').textContent, '保存した条件はありません。');
  assert.equal(field('message').textContent, '');
  assert.equal(field('name').value, ' new name ');
  assert.equal(field('q').value, 'term');
});

for (const scenario of ['edited', 'filters only', 'unchanged', 'different session', 'readonly', 'hidden', 'conflict']) {
  test('private deletion protects unsaved input: ' + scenario, async () => {
    const post = Promise.withResolvers();
    const item = { id: 'one', name: '初動確認', conditions: 'severity=high&limit=50', revision: 1 };
    let items = [item];
    let context = 'a'.repeat(64);
    let token = 'once';
    const fetch = (url, options) => options.method === 'POST' ? post.promise : {
      ok: true, headers: contextHeaders(context), json: async () => ({ items, csrf_token: token }),
    };
    const { field, selectPrivate } = await openSyntheticTab({ fetch }, 320);
    selectPrivate();
    if (scenario !== 'unchanged') {
      field('q').value = 'draft';
      if (scenario !== 'filters only') field('name').value = ' new name ';
    }
    field('name').setSelectionRange = () => {};
    field('delete').focus();
    field('delete').click();
    assert.equal(field('q').value, '');
    assert.equal(field('name').value, '');
    if (scenario === 'different session') context = 'b'.repeat(64);
    if (scenario === 'readonly') token = undefined;
    if (scenario === 'hidden') {
      field('document').hidden = true;
      field('document').visibilitychange();
    }
    items = [];
    post.resolve(scenario === 'conflict' ? { ok: false, status: 409 } :
      { ok: true, json: async () => ({ id: 'one', revision: 0 }) });
    await settle();
    assert.equal(field('q').value, ['edited', 'filters only'].includes(scenario) ? 'draft' : '');
    assert.equal(field('name').value, scenario === 'edited' ? ' new name ' : '');
    assert.equal(field('picker').value, '');
    assert.equal(field('delete').disabled, true);
  });
}

for (const action of ['open', 'refresh']) {
  for (const scenario of ['remaining', 'empty', 'failed', 'moved']) {
    test('private ' + action + ' after another tab deletes the selection: ' + scenario, async () => {
      const first = { id: 'one', name: '初動確認', conditions: 'severity=high', revision: 1 };
      const other = { ...first, id: 'two', name: '担当確認', conditions: 'severity=low' };
      const reload = Promise.withResolvers();
      let items = [first, other];
      const fetch = async (url, options) => {
        if (url === '/findings/saved/private/results') {
          assert.equal(new URLSearchParams(options.headers['X-Finding-Search']).get('id'), first.id);
          return { ok: false, status: 404 };
        }
        assert.equal(url, '/findings/saved/private');
        if (!items) return reload.promise;
        return { ok: true, headers: contextHeaders(), json: async () => ({ items, csrf_token: 'once' }) };
      };
      const { field, selectPrivate } = await openSyntheticTab({ fetch }, 360);
      selectPrivate();
      items = null;
      field(action).focus();
      field(action).click();
      await settle();
      assert.equal(field('document').activeElement, field('access'));
      if (scenario === 'moved') field('back').focus();
      items = scenario === 'empty' || scenario === 'failed' ? [] : [other];
      reload.resolve(scenario === 'failed' ? { ok: false, status: 503 } :
        { ok: true, headers: contextHeaders(), json: async () => ({ items, csrf_token: 'fresh' }) });
      await settle();
      if (scenario === 'failed') {
        assert.match(field('access').textContent, /確認できません。一覧を再取得/);
        assert.equal(field('write').disabled, true);
        assert.equal(field('document').activeElement, field('refresh'));
        field('refresh').click();
        await settle();
      }
      const target = scenario === 'moved' ? 'back' : items.length ? 'catalog' : 'refresh';
      assert.equal(field('document').activeElement, field(target));
      assert.deepEqual(field('catalog').items.map(option => option.value), ['', ...items.map(item => item.id)]);
      assert.equal(field('open').ariaLabel, null);
      assert.equal(field('delete').disabled, true);
      if (!items.length) {
        assert.equal(field('catalog').disabled, true);
        assert.equal(field('open').disabled, true);
        assert.equal(field('refresh').disabled, false);
        assert.equal(field('write').disabled, false);
        assert.doesNotMatch(field('access').textContent, /選び直し/);
        assert.match(field('access').textContent, action === 'open' && scenario === 'empty'
          ? /保存内容が変わりました。本人用の検索は 0 件です。.*一覧を再取得/
          : /本人用の検索は 0 件です。/);
      }
      if (scenario === 'remaining') {
        if (action === 'open') assert.match(field('access').textContent, /選び直し/);
        field('catalog').value = other.id;
        field('catalog').change();
        assert.equal(field('open').ariaLabel, '自分の検索を実行（担当確認）');
        assert.doesNotMatch(field('access').textContent, /選び直し/);
      }
    });
  }
}

for (const scenario of ['erased', 'blank', 'failed', 'moved before', 'moved during']) {
  test('private conflict while the temporary name is empty: ' + scenario, async () => {
    const server = mockSession();
    const { field, selectPrivate } = await openSyntheticTab(server, 360);
    selectPrivate();
    server.delayedResult = Promise.withResolvers();
    server.delayed = Promise.withResolvers();
    field('open').focus();
    field('open').click();
    const input = field('name');
    input.focus();
    if (scenario !== 'blank') {
      for (const value of ['draft', '']) {
        input.value = value;
        field('form').input({ target: input });
      }
    }
    if (scenario === 'moved before') field('back').focus();
    server.delayedResult.resolve({ ok: false, status: 409 });
    await settle();
    assert.equal(field('document').activeElement, field(scenario === 'moved before' ? 'back' : 'access'));
    if (scenario === 'moved during') field('back').focus();
    const other = { id: 'two', name: '担当確認', revision: 1, conditions: 'severity=low' };
    server.delayed.resolve(scenario === 'failed' ? { ok: false, status: 503 } :
      { ok: true, headers: contextHeaders(server.context), json: async () => ({ items: [other], csrf_token: 'fresh' }) });
    await settle();
    const target = scenario.startsWith('moved') ? 'back' : scenario === 'failed' ? 'refresh' : 'catalog';
    assert.equal(field('document').activeElement, field(target));
    assert.equal(input.value, '');
    assert.equal(field('severity').value, '');
    assert.equal(field('catalog').value, '');
    assert.equal(field('picker').value, '');
    assert.deepEqual(server.writes, []);
    assert.deepEqual(server.searches, ['/findings/saved/private/results']);
  });
}

for (const scenario of ['remaining', 'empty', 'failed', 'moved before', 'moved during']) {
  test('private search loses its target after Tab to update: ' + scenario, async () => {
    const server = mockSession();
    const { field, selectPrivate } = await openSyntheticTab(server, 360);
    selectPrivate();
    server.delayedResult = Promise.withResolvers();
    server.delayed = Promise.withResolvers();
    field('open').focus();
    field('open').click();
    assert.equal(field('write').disabled, false);
    field('write').focus();
    if (scenario === 'moved before') field('back').focus();
    assert.equal(server.reads, 1);
    server.delayedResult.resolve({ ok: false, status: 404 });
    await settle();
    assert.equal(server.reads, 2);
    assert.equal(field('write').disabled, true);
    assert.equal(field('document').activeElement, field(scenario === 'moved before' ? 'back' : 'access'));
    if (scenario === 'moved during') field('back').focus();

    const other = { id: 'two', name: '担当確認', revision: 1, conditions: 'severity=low' };
    const items = scenario === 'empty' ? [] : [other];
    server.delayed.resolve(scenario === 'failed' ? { ok: false, status: 503 } :
      { ok: true, headers: contextHeaders(server.context), json: async () => ({ items, csrf_token: 'fresh' }) });
    await settle();
    const target = scenario.startsWith('moved') ? 'back' : scenario === 'remaining' ? 'catalog' : 'refresh';
    assert.equal(field('document').activeElement, field(target));
    assert.equal(field('catalog').value, '');
    assert.equal(field('write').ariaLabel, null);
    assert.deepEqual(server.writes, []);
    assert.deepEqual(server.searches, ['/findings/saved/private/results']);
  });
}

for (const scenario of ['recall', 'body', 'moved', 'edited', 'newer']) {
  test('temporary rerun handles a late 503 after successful recheck: ' + scenario, async () => {
    const server = mockSession();
    const result = Promise.withResolvers();
    const { field, saveLocal, noPreviousData } = await openSyntheticTab(server, 390);
    await saveLocal();
    server.delayedResult = result;
    field('document').body = field('body');
    field(scenario === 'body' ? 'body' : 'recall').focus();
    field('recall').click();
    await settle();
    assert.equal(server.reads, 2);
    assert.equal(server.searches.length, 2);
    server.delayedResult = null;
    if (scenario === 'moved') field('back').focus();
    if (scenario === 'edited') {
      field('q').value = 'changed';
      field('form').input({ target: field('q') });
    }
    if (scenario === 'newer') {
      field('form').submit({ preventDefault() {} });
      await settle();
    }
    result.resolve({ ok: false, status: 503 });
    await settle();
    if (scenario === 'edited' || scenario === 'newer') {
      assert.equal(field('q').value, scenario === 'edited' ? 'changed' : 'private-term');
      assert.equal(field('output').child?.id, scenario === 'edited' ? undefined : 'result');
      assert.equal(field('document').activeElement === field('recall'), true);
      return;
    }
    noPreviousData();
    assert.match(field('message').textContent, /一覧を再取得/);
    assert.equal(field('document').activeElement === field(scenario === 'moved' ? 'back' : 'refresh'), true);
    field('refresh').click();
    await settle();
    assert.equal(server.reads, 3);
    assert.equal(field('run').disabled, false);
  });
}

// Two tabs share one synthetic session and its one-use token. No cookies,
// network, browser storage or external identity service are involved.
function mockSession(conditions = 'severity=high&limit=50') {
  const server = {
    context: 'a'.repeat(64), token: 'once-1', revision: 1,
    reads: 0, writes: [], searches: [], requests: [], blocked: false,
  };
  server.fetch = async (url, options) => {
    server.requests.push([url, options.body?.toString(), options.headers]);
    if (url === '/findings/saved/private') {
      server.reads++;
      if (server.delayed) return server.delayed.promise;
      if (server.blocked) return { ok: false, status: 401 };
      const data = { csrf_token: server.token, items: [
        { id: 'one', name: '初動確認', revision: server.revision, conditions }
      ] };
      return { ok: true, headers: contextHeaders(server.context), json: async () => data };
    }
    if (url === '/settings/finding-searches') {
      const command = Object.fromEntries(options.body);
      server.writes.push(command);
      if (command.csrf_token !== server.token) return { ok: false, status: 403 };
      server.token = 'once-' + (server.revision + 1);
      if (Number(command.revision) !== server.revision) return { ok: false, status: 409 };
      const receipt = { id: 'one', revision: ++server.revision };
      return { ok: true, json: async () => receipt };
    }
    server.searches.push(url);
    if (server.delayedResult) return server.delayedResult.promise;
    return { ok: true, status: 200, headers: contextHeaders(server.context), text: async () => 'result' };
  };
  return server;
}

async function openSyntheticTab(server, width) {
  const { page, field, start } = syntheticPage(width);
  const history = [null];
  page.history = {
    get state() { return history.at(-1); },
    pushState(value) { history.push(structuredClone(value)); },
  };
  field('private').dataset = { version: 'v1' };
  start(server.fetch);
  page.pageshow();
  await settle();
  function selectPrivate() {
    field('catalog').value = 'one';
    field('catalog').change();
  }
  async function saveLocal() {
    field('name').value = 'local-only-name';
    field('q').value = 'private-term';
    field('save').click();
    await settle();
    assert.equal(field('picker').value, 'local-only-name');
    assert.match(field('label').textContent, /local-only-name/);
    assert.doesNotMatch(field('label').textContent, /private-term/);
  }
  function noPreviousData() {
    assert.doesNotMatch(field('label').textContent, /local-only-name|private-term/);
    assert.equal(field('picker').items.some(o => o.value === 'local-only-name'), false);
    assert.equal(field('q').value, '');
    assert.equal(field('name').value, '');
    assert.equal(field('output').child, undefined);
    assert.equal(field('recall').disabled, true);
    assert.doesNotMatch(JSON.stringify(history), /local-only-name|private-term|once-|a{64}/);
    assert.doesNotMatch(JSON.stringify(server.requests), /local-only-name|a{64}/);
  }
  return { page, field, history, selectPrivate, saveLocal, noPreviousData };
}

for (const [kind, phase] of [
  ['temporary', 'results'], ['private', 'results'],
  ['temporary', 'pending'], ['private', 'pending'],
]) {
  const actions = ['idle', 'focus', 'scroll', 'success'];
  if (phase === 'results') actions.push('detail layout shift', 'detail wheel');
  for (const action of actions) {
    test('catalog on tab return: ' + kind + ' ' + phase + ' ' + action, async () => {
      const server = phase === 'pending' ? mockSession('severity=high&limit=1') : mockSession();
      const { field, page, selectPrivate, saveLocal, noPreviousData } = await openSyntheticTab(server, 390);
      if (phase === 'pending') server.delayedResult = Promise.withResolvers();
      if (kind === 'private') {
        selectPrivate();
        field('open').click();
        await settle();
      } else if (server.delayedResult) {
        field('name').value = 'local-only-name';
        field('severity').value = 'high';
        field('limit').value = '1';
        field('save').click();
        await settle();
      } else await saveLocal();
      const doc = field('document');
      doc.activeElement = doc.body = field('body');
      if (action.startsWith('detail')) {
        field('output').click({
          isTrusted: true,
          target: { closest: selector => selector === 'h3 a[aria-describedby="saved-tab-hint"]' },
        });
      }
      page.scrollY = 661;
      const refresh = field('refresh');
      const scrolls = [];
      refresh.getBoundingClientRect = () => ({ top: -198 });
      refresh.scrollIntoView = options => scrolls.push(options.block);
      doc.hidden = true;
      doc.visibilitychange();
      noPreviousData();
      const pending = server.delayed = Promise.withResolvers();
      doc.hidden = false;
      doc.visibilitychange();
      delete server.delayed;
      if (server.delayedResult) {
        server.delayedResult.resolve({ ok: true, headers: contextHeaders(server.context), text: async () => 'result' });
        await settle();
        noPreviousData();
      }
      if (action === 'focus') field('back').focus();
      if (action === 'scroll') page.scrollY -= 180;
      if (action === 'detail layout shift') page.scrollY -= 22;
      if (action === 'detail wheel') page.wheel(); // At a scroll boundary, the offset stays unchanged.
      pending.resolve(action === 'success'
        ? { ok: true, headers: contextHeaders(server.context), json: async () => ({ items: [], csrf_token: server.token }) }
        : { ok: false, status: 503 });
      await settle();
      const recover = action === 'idle' || action === 'detail layout shift';
      const expected = recover ? refresh : action === 'focus' ? field('back') : doc.body;
      assert.equal(doc.activeElement, expected);
      assert.deepEqual(scrolls, recover ? ['center'] : []);
      if (action !== 'success') {
        noPreviousData();
        assert.match(field('access').textContent, /一覧を再取得/);
        assert.equal(refresh.disabled, false);
        refresh.click();
        await settle();
        noPreviousData();
        assert.equal(field('form').inert, false);
      }
      assert.equal(server.searches.length, 1);
    });
  }
}

for (const action of ['idle', 'Tab', 'wheel', 'typing', 'edited before leaving', 'success']) {
  test('tab return from the focused query after Firefox scrolls: ' + action, async () => {
    const server = mockSession();
    const { field, page, saveLocal, noPreviousData } = await openSyntheticTab(server, 320);
    await saveLocal();
    const doc = field('document');
    doc.body = field('body');
    field('q').focus();
    if (action === 'edited before leaving') {
      field('q').value += 'x';
      field('form').input({ target: field('q') });
      assert.equal(field('output').child, undefined);
    }
    page.innerHeight = 568;
    page.scrollY = 826;
    doc.hidden = true;
    doc.visibilitychange();
    noPreviousData();
    doc.activeElement = doc.body;
    const pending = server.delayed = Promise.withResolvers();
    doc.hidden = false;
    doc.visibilitychange();
    page.scrollY = action === 'wheel' ? 0 : 22;
    if (action === 'wheel') page.wheel();
    if (action === 'typing') page.keydown({ key: 'a' });
    if (action === 'Tab') {
      page.keydown({ key: 'Tab' });
      field('back').focus();
    }
    const refresh = field('refresh');
    const scrolls = [];
    refresh.getBoundingClientRect = () => ({ top: 518 });
    field('access').getBoundingClientRect = () => ({ bottom: 670 });
    refresh.scrollIntoView = options => scrolls.push(options.block);
    pending.resolve(action === 'success'
      ? { ok: true, headers: contextHeaders(server.context), json: async () => ({ items: [], csrf_token: server.token }) }
      : { ok: false, status: 503 });
    await settle();
    const expected = action === 'idle' ? refresh : action === 'Tab' ? field('back') : doc.body;
    assert.equal(doc.activeElement === expected, true);
    assert.deepEqual(scrolls, action === 'idle' ? ['center'] : []);
    if (action !== 'success') {
      noPreviousData();
      assert.match(field('access').textContent, /一覧を再取得/);
    }
    assert.equal(server.searches.length, 1);
  });
}

for (const action of ['idle', 'focus', 'wheel', 'success', 'auto scroll', 'auto scroll then Tab']) {
  test('tab return after temporary deletion in Firefox: ' + action, async () => {
    const server = mockSession();
    const { field, page, noPreviousData } = await openSyntheticTab(server, 320);
    field('q').value = 'browser';
    for (const name of ['first', 'local-only-name', 'third']) {
      field('name').value = name;
      field('save').click();
      await settle();
    }
    field('picker').value = 'local-only-name';
    field('picker').change();
    await settle();
    field('recall').click();
    await settle();
    field('clear').click();
    const doc = field('document');
    doc.body = field('body');
    assert.equal(doc.activeElement, field('picker'));
    doc.hidden = true;
    doc.visibilitychange();
    noPreviousData();
    assert.equal(field('picker').disabled, true);
    // Also exercise a wheel at the top boundary after focus has already cleared.
    if (action === 'wheel') doc.activeElement = doc.body;
    if (action.startsWith('auto scroll')) {
      doc.activeElement = doc.body;
      page.scrollY = 688;
    }
    const pending = server.delayed = Promise.withResolvers();
    doc.hidden = false;
    doc.visibilitychange();
    doc.activeElement = doc.body;
    if (action.startsWith('auto scroll')) page.scrollY = 22;
    if (action === 'auto scroll then Tab') {
      page.keydown({ key: 'Tab' });
      field('back').focus();
    }
    if (action === 'focus') field('back').focus();
    if (action === 'wheel') page.wheel?.();
    pending.resolve(action === 'success'
      ? { ok: true, headers: contextHeaders(server.context), json: async () => ({ items: [], csrf_token: server.token }) }
      : { ok: false, status: 503 });
    await settle();
    const target = action === 'idle' || action === 'auto scroll' ? 'refresh'
      : action === 'focus' || action === 'auto scroll then Tab' ? 'back' : 'body';
    assert.equal(doc.activeElement === field(target), true);
    if (action === 'success') {
      assert.deepEqual(field('picker').items.map(option => option.value), ['', 'first', 'third']);
      assert.equal(field('output').child, undefined);
    } else {
      noPreviousData();
      assert.match(field('access').textContent, /一覧を再取得/);
    }
    assert.equal(server.searches.length, 4);
    assert.equal(server.writes.length, 0);
  });
}

const draftScenarios = ['same', 'moved', 'changed', 'readonly', 'failed', 'late', 'reset', 'erased'];
for (const [status, scenario] of [
  ...draftScenarios.map(s => [409, s]),
  ...[...draftScenarios, 'empty', 'promoted', 'moved before'].map(s => [404, s]),
]) {
  test('private ' + status + ' keeps a temporary draft detached: ' + scenario, async () => {
    const server = mockSession('severity=high&environment=prod&limit=50');
    if (scenario === 'promoted') server.token = undefined;
    const { field, page, selectPrivate, saveLocal, noPreviousData } = await openSyntheticTab(server, 390);
    await saveLocal();
    selectPrivate();
    const result = server.delayedResult = Promise.withResolvers();
    field('open').click();
    const input = field('name');
    let selection;
    Object.assign(input, {
      value: ' draft ', selectionStart: 3, selectionEnd: 6, selectionDirection: 'backward',
      setSelectionRange(...args) { selection = args; },
    });
    input.focus();
    field('form').input({ target: input });
    if (scenario === 'reset') field('reset').click();
    if (scenario === 'moved before') field('back').focus();
    if (scenario === 'erased') {
      input.value = '';
      field('form').input({ target: input });
    }
    const check = server.delayed = Promise.withResolvers();
    result.resolve({ ok: false, status });
    await settle();
    assert.equal(input.value, '');
    assert.equal(field('severity').value, '');
    if (scenario === 'reset') {
      assert.equal(server.reads, 1);
      return;
    }
    assert.equal(field('form').inert, true);
    if (scenario === 'moved') field('back').focus();
    if (scenario === 'late') {
      server.delayed = null;
      page.popstate({ state: null });
      await settle();
      input.value = 'new';
    }
    const next = status === 409
      ? { id: 'one', name: '初動確認', revision: 2 }
      : { id: 'two', name: '担当確認', revision: 1 };
    check.resolve({
      ok: scenario !== 'failed',
      headers: contextHeaders(scenario === 'changed' ? 'b'.repeat(64) : server.context),
      json: async () => ({
        csrf_token: scenario === 'readonly' ? undefined : 'fresh',
        items: scenario === 'empty' ? [] : [{ ...next, conditions: 'severity=low&limit=50' }],
      }),
    });
    await settle();
    assert.equal(server.writes.length, 0);
    assert.equal(server.searches.length, 2);
    if (scenario === 'late') {
      assert.equal(input.value, 'new');
    } else if (scenario === 'erased' || scenario === 'promoted') {
      assert.equal(field('document').activeElement, field(scenario === 'erased' ? 'catalog' : 'refresh'));
      assert.equal(input.value, '');
      assert.equal(field('severity').value, '');
    } else if (['changed', 'readonly', 'failed'].includes(scenario)) {
      noPreviousData();
      assert.equal(field('severity').value, '');
      assert.equal(field('document').activeElement, field('refresh'));
    } else {
      assert.equal(input.value, ' draft ');
      assert.deepEqual(selection, [3, 6, 'backward']);
      assert.equal(field('document').activeElement, scenario.startsWith('moved') ? field('back') : input);
      assert.equal(field('severity').value, 'high');
      assert.equal(field('environment').value, 'prod');
      assert.equal(field('catalog').value, '');
      assert.equal(field('picker').value, '');
      assert.equal(field('write').ariaLabel, null);
      assert.equal(field('delete').disabled, true);
      assert.match(field('access').textContent, scenario === 'empty' ? /0 件.*一覧を再取得/ : /選び直/);
      if (status === 404) {
        assert.equal(field('catalog').items.some(o => o.value === 'one'), false);
        server.delayedResult = null;
        field('save').click();
        await settle();
        assert.equal(field('picker').value, 'draft');
        assert.equal(server.searches.length, 3);
        assert.equal(server.searches.at(-1), '/findings/saved/results');
        assert.deepEqual(server.writes, []);
        if (scenario === 'empty') return;
      }
      input.value = 'local-only-name';
      field('save').click();
      assert.match(field('message').textContent, /同じ保存名/);
      field('catalog').value = next.id;
      field('catalog').change();
      assert.equal(field('severity').value, 'low');
      assert.equal(field('environment').value, '');
      assert.equal(input.value, '');
    }
  });
}

for (const [scenario, target] of [
  ['same', 'picker'], ['moved', 'back'], ['changed', 'refresh'], ['failed', 'refresh'],
]) {
  test('temporary selection respects keyboard focus during session check: ' + scenario, async () => {
    const server = mockSession();
    const { field, saveLocal } = await openSyntheticTab(server, 390);
    await saveLocal();
    if (scenario === 'changed') server.context = 'b'.repeat(64);
    if (scenario === 'failed') server.blocked = true;
    field('picker').focus();
    field('picker').change();
    assert.equal(field('document').activeElement === field('access'), true);
    if (scenario === 'moved') field('back').focus();
    await settle();
    assert.equal(field('document').activeElement === field(target), true);
    assert.equal(server.searches.length, 1);
  });
}

for (const [scenario, target] of [
  ['same', 'recall'], ['moved', 'back'], ['changed', 'refresh'], ['failed', 'refresh'],
]) {
  test('temporary rerun respects keyboard focus during session check: ' + scenario, async () => {
    const server = mockSession();
    const { field, saveLocal } = await openSyntheticTab(server, 390);
    await saveLocal();
    if (scenario === 'changed') server.context = 'b'.repeat(64);
    if (scenario === 'failed') server.blocked = true;
    field('recall').focus();
    field('recall').click();
    assert.equal(field('document').activeElement === field('access'), true);
    if (scenario === 'moved') field('back').focus();
    await settle();
    assert.equal(field('document').activeElement === field(target), true);
    assert.equal(server.searches.length, target === 'refresh' ? 1 : 2);
  });
}

for (const width of [1366, 390]) {
  test('history never restores the previous user during or after a switch at ' + width + 'px', async () => {
    const server = mockSession();
    const tab = await openSyntheticTab(server, width);
    const { field, page, history } = tab;
    tab.selectPrivate();
    field('open').click();
    await settle();
    await tab.saveLocal();
    assert.deepEqual(history, [null, { search: 'one', offset: 0 }, null]);
    server.delayed = Promise.withResolvers();
    page.popstate({ state: history[1] });
    tab.noPreviousData();
    field('picker').value = 'local-only-name';
    field('picker').change();
    field('recall').click();
    tab.noPreviousData();
    // Same visible catalog contents and even the same mock CSRF text do
    // not establish continuity. An older successful read must not win.
    const old = server.delayed;
    server.delayed = null;
    server.context = 'b'.repeat(64);
    page.popstate({ state: null });
    await settle();
    old.resolve({ ok: true, headers: contextHeaders(), json: async () => ({ items: [] }) });
    await settle();
    tab.noPreviousData();
    field('picker').value = 'local-only-name';
    field('picker').change();
    field('recall').click();
    await settle();
    tab.noPreviousData();
    assert.equal(server.searches.length, 2);
  });

  test('a new owner cannot restore a previous history entry or recall across a tab switch at ' + width + 'px', async () => {
    for (const event of ['history', 'recall', 'visibility', 'results']) {
      const server = mockSession();
      const tab = await openSyntheticTab(server, width);
      await tab.saveLocal();
      const { field, page } = tab;
      server.context = 'b'.repeat(64);
      if (event === 'history') {
        page.popstate({ state: { search: 'one', offset: 0 } });
        tab.noPreviousData();
        // Simulate a browser restoring persisted values after popstate.
        field('name').value = 'local-only-name';
        field('q').value = 'private-term';
      } else if (event === 'recall') {
        field('recall').click();
      } else if (event === 'visibility') {
        field('document').hidden = true;
        field('document').visibilitychange();
        tab.noPreviousData();
        field('document').hidden = false;
        field('document').visibilitychange();
      } else {
        field('form').submit({ preventDefault() {} });
      }
      await settle();
      tab.noPreviousData();
      assert.equal(server.searches.length, event === 'results' ? 2 : 1);
      assert.equal(server.writes.length, 0);
      // A later successful check of the first user cannot resurrect the map.
      server.context = 'a'.repeat(64);
      field('refresh').click();
      await settle();
      tab.noPreviousData();
    }
  });

  test('one spent CSRF in another tab rechecks once and keeps the same user’s local searches at ' + width + 'px', async () => {
    const server = mockSession();
    const tab = await openSyntheticTab(server, width);
    const other = await openSyntheticTab(server, width);
    await tab.saveLocal();
    tab.selectPrivate();
    other.selectPrivate();
    other.field('write').click();
    await settle();
    const before = server.reads;
    tab.field('write').click();
    await settle();
    assert.equal(server.reads, before + 1);
    assert.equal(server.revision, 2);
    assert.deepEqual(server.writes.map(w => w.csrf_token), ['once-1', 'once-1']);
    assert.match(tab.field('access').textContent, /最新の一覧/);
    assert.equal(tab.field('catalog').value, '');
    assert.ok(tab.field('picker').items.some(o => o.value === 'local-only-name'));
    tab.field('picker').value = 'local-only-name';
    tab.field('picker').change();
    await settle();
    assert.equal(tab.field('q').value, 'private-term');
    assert.equal(tab.field('name').value, 'local-only-name');
    assert.doesNotMatch(JSON.stringify(server.requests), /local-only-name|a{64}/);
    tab.field('recall').click();
    await settle();
    assert.equal(tab.field('output').child.id, 'result');
    assert.equal(server.writes.length, 2);
    tab.selectPrivate();
    tab.field('write').click();
    await settle();
    assert.equal(server.writes[2].csrf_token, 'once-2');
    assert.equal(server.writes[2].revision, '2');
    assert.equal(server.revision, 3);
  });

  test('revocation, lost identity and a different user after 403 clear local data at ' + width + 'px', async () => {
    for (const mode of ['expired', 'missing', 'malformed', 'different', 'read-only']) {
      const server = mockSession();
      const tab = await openSyntheticTab(server, width);
      await tab.saveLocal();
      tab.selectPrivate();
      server.token = 'other-token';
      if (mode === 'expired') server.blocked = true;
      if (mode === 'missing') server.context = null;
      if (mode === 'malformed') server.context = 'invalid';
      if (mode === 'different') server.context = 'b'.repeat(64);
      if (mode === 'read-only') server.token = undefined;
      tab.field('write').click();
      await settle();
      tab.noPreviousData();
      assert.equal(server.writes.length, 1);
      assert.equal(server.revision, 1);
      server.blocked = false;
      server.context = 'a'.repeat(64);
      server.token = 'fresh';
      tab.field('refresh').click();
      await settle();
      tab.noPreviousData();
    }
  });
}

for (const mode of ['private', 'temporary', 'standalone']) {
  for (const moveAway of [false, true]) {
    test('retry failed pagination with the same query and offset: ' + mode + ', move away: ' + moveAway, async () => {
      const server = mockSession();
      const fetch = server.fetch;
      const attempts = [];
      server.fetch = async (url, options) => {
        if (url.endsWith('/results')) {
          attempts.push([url, options.headers['X-Finding-Search']]);
          if (attempts.length === 3) throw new TypeError('offline');
          if (attempts.length === 4) return { ok: false, status: 503 };
        }
        return fetch(url, options);
      };
      const tab = mode === 'standalone' ? syntheticPage() : await openSyntheticTab(server);
      const { field, history } = tab;
      if (mode === 'standalone') tab.start(server.fetch);
      if (mode === 'private') {
        tab.selectPrivate();
        field('open').click();
      } else {
        field('q').value = 'sample';
        field('name').value = 'local';
        field('save').click();
      }
      await settle();
      const click = button => field('output').click({ target: { closest: () => button } });
      click({ dataset: { offset: '50' } });
      await settle();
      const previous = field('output').child;
      const before = structuredClone(history);
      field('heading').textContent = '検索結果 125件（51–100 件目）';
      let next = { dataset: { offset: '100' } };
      for (let i = 0; i < 2; i++) {
        click(next);
        if (moveAway) field('q').focus();
        await settle();
        assert.match(field('message').textContent, /失敗.*51–100/);
        assert.equal(field('document').activeElement, field(moveAway ? 'q' : 'message'));
        assert.deepEqual(history, before);
        assert.equal(field('output').lastElementChild, previous);
        assert.equal(field(mode === 'private' ? 'severity' : 'q').value, mode === 'private' ? 'high' : 'sample');
        next = field('output').child;
        assert.match(next.textContent, /再試行/);
      }
      click(next);
      await settle();
      assert.equal(attempts.length, 5);
      assert.deepEqual(attempts[2], attempts[3]);
      assert.deepEqual(attempts[2], attempts[4]);
      assert.equal(new URLSearchParams(attempts[4][1]).get('offset'), '100');
      assert.equal(field('output').items.length, 1);
      assert.equal(field('document').activeElement, field('heading'));
      if (mode === 'private') assert.deepEqual(history.at(-1), { search: 'one', offset: 100 });
    });
  }
}

test('failed pagination never restores an unverified page or overwrites a later edit', async () => {
  for (const mode of ['denied', 'changed', 'read-only', 'revision', 'unavailable', 'edit']) {
    const server = mockSession();
    const fetch = server.fetch;
    server.fetch = async (url, options) => {
      if (url.endsWith('/results') && server.searches.length === 2) {
        if (mode === 'denied') return { ok: false, status: 403 };
        throw new TypeError('offline');
      }
      return fetch(url, options);
    };
    const tab = await openSyntheticTab(server);
    await tab.saveLocal();
    tab.selectPrivate();
    tab.field('open').click();
    await settle();
    if (mode === 'changed') server.context = 'b'.repeat(64);
    if (mode === 'read-only') server.token = undefined;
    if (mode === 'revision') server.revision++;
    if (mode === 'unavailable') server.blocked = true;
    if (mode === 'edit') server.delayed = Promise.withResolvers();
    tab.field('output').click({ target: { closest: () => ({ dataset: { offset: '50' } }) } });
    await settle();
    assert.equal(server.reads, mode === 'denied' ? 1 : 2);
    if (mode === 'edit') {
      const q = tab.field('q');
      q.value = 'new';
      q.focus();
      tab.field('form').input({ target: q });
      server.delayed.resolve({
        ok: true, headers: contextHeaders(),
        json: async () => ({
          items: [{ id: 'one', revision: 1, conditions: 'severity=high&limit=50' }],
          csrf_token: server.token,
        }),
      });
      await settle();
      assert.equal(q.value, 'new');
      assert.equal(tab.field('document').activeElement, q);
      assert.equal(tab.field('output').child, undefined);
    } else {
      tab.noPreviousData();
    }
    assert.equal(server.writes.length, 0);
  }
});

for (const scenario of ['same', 'changed', 'denied', 'readonly', 'moved', 'late', 'success', 'filter']) {
  test('a rename during temporary rerun respects session continuity: ' + scenario, async () => {
    const server = mockSession();
    const result = Promise.withResolvers();
    const fetch = server.fetch;
    server.fetch = (url, options) => url.endsWith('/results') && server.searches.length
      ? result.promise : fetch(url, options);
    const { field, page, saveLocal, noPreviousData } = await openSyntheticTab(server, 390);
    await saveLocal();
    field('recall').click();
    await settle();
    field('name').focus();
    let selection;
    Object.assign(field('name'), {
      selectionStart: 1, selectionEnd: 3, selectionDirection: 'backward',
      setSelectionRange(...args) { selection = args; },
    });
    field('name').value = ' draft ';
    field('form').input({ target: field('name') });
    if (scenario === 'filter') {
      field('q').value = 'new';
      field('form').input({ target: field('q') });
    }
    const check = Promise.withResolvers();
    server.delayed = check;
    result.resolve(scenario === 'success'
      ? { ok: true, status: 200, headers: contextHeaders(), text: async () => 'latest' }
      : { ok: false, status: 503 });
    await settle();
    if (scenario === 'success' || scenario === 'filter') {
      assert.equal(server.reads, 2);
      assert.equal(field('name').value, ' draft ');
      assert.equal(field('q').value, scenario === 'filter' ? 'new' : 'private-term');
      assert.equal(field('output').child?.id, scenario === 'success' ? 'latest' : undefined);
      return;
    }
    noPreviousData();
    assert.equal(field('form').inert, true);
    assert.equal(field('refresh').disabled, true);
    assert.equal(field('document').activeElement, field('access'));
    if (scenario === 'moved') field('back').focus();
    if (scenario === 'late') {
      server.delayed = null;
      page.popstate({ state: null });
      await settle();
      field('name').value = 'new';
    }
    check.resolve({
      ok: scenario !== 'denied',
      headers: contextHeaders(scenario === 'changed' ? 'b'.repeat(64) : server.context),
      json: async () => ({ items: [], csrf_token: scenario === 'readonly' ? undefined : server.token }),
    });
    await settle();
    if (scenario === 'late') {
      assert.equal(field('name').value, 'new');
    } else if (['changed', 'denied', 'readonly'].includes(scenario)) {
      noPreviousData();
      assert.equal(field('document').activeElement, field('refresh'));
      assert.match(field('access').textContent, /消去|再取得/);
      assert.equal(field('run').disabled, scenario === 'denied');
    } else {
      assert.equal(field('name').value, ' draft ');
      assert.equal(field('q').value, 'private-term');
      assert.equal(field('picker').value, 'local-only-name');
      assert.equal(field('save').textContent, '条件を一時保存');
      assert.equal(field('output').child, undefined);
      assert.match(field('message').textContent, /検索に失敗/);
      assert.equal(field('document').activeElement, field(scenario === 'moved' ? 'back' : 'name'));
      assert.deepEqual(selection, scenario === 'moved' ? undefined : [1, 3, 'backward']);
    }
    assert.equal(server.writes.length, 0);
  });
}

for (const scenario of ['reload', 'failed', 'rejected', 'edited', 'moved before', 'moved during']) {
  test('private search response after moving to the query: ' + scenario, async () => {
    const server = mockSession();
    const { field, selectPrivate } = await openSyntheticTab(server, 360);
    selectPrivate();
    server.delayedResult = Promise.withResolvers();
    server.delayed = Promise.withResolvers();
    field('open').focus();
    field('open').click();
    const query = field('q');
    query.focus();
    if (scenario === 'edited') {
      query.value = 'draft';
      field('form').input({ target: query });
    }
    if (scenario === 'moved before') field('back').focus();
    server.delayedResult.resolve({ ok: false, status: scenario === 'rejected' ? 503 : 409 });
    await settle();
    if (scenario === 'edited' || scenario === 'rejected') {
      assert.equal(server.reads, 1);
      assert.equal(field('form').inert, scenario === 'rejected');
      assert.equal(query.value, scenario === 'edited' ? 'draft' : '');
      assert.equal(field('document').activeElement, scenario === 'edited' ? query : field('refresh'));
    } else {
      assert.equal(field('form').inert, true);
      assert.equal(field('document').activeElement, field(scenario === 'moved before' ? 'back' : 'access'));
      if (scenario === 'moved during') field('back').focus();
      server.delayed.resolve(scenario === 'failed' ? { ok: false, status: 503 } : {
        ok: true, headers: contextHeaders(server.context),
        json: async () => ({ items: [{ id: 'two', name: 'other', revision: 1 }], csrf_token: 'fresh' }),
      });
      await settle();
      const target = scenario.startsWith('moved') ? 'back' : scenario === 'failed' ? 'refresh' : 'catalog';
      assert.equal(field('document').activeElement, field(target));
      assert.equal(field('form').inert, scenario === 'failed');
      assert.equal(field('catalog').value, '');
    }
    assert.deepEqual(server.searches, ['/findings/saved/private/results']);
    assert.deepEqual(server.writes, []);
  });
}
