import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { runInNewContext } from 'node:vm';

const html = readFileSync(new URL('../internal/web/templates/dashboard.html', import.meta.url), 'utf8');
const marker = '<script id="dashboard-script">';
const start = html.indexOf(marker);
assert.notEqual(start, -1, 'dashboard script missing');
assert.equal(html.lastIndexOf(marker), start, 'duplicate dashboard script');
const end = html.indexOf('</script>', start + marker.length);
assert.ok(end > start + marker.length, 'dashboard script empty or unclosed');
const script = html.slice(start + marker.length, end);
const fragment = html.match(/<script id="dashboard-fragment">([\s\S]*?)<\/script>/)?.[1];
assert.ok(fragment, 'dashboard fragment script missing');

function fixture(value, defaultValue, href = 'https://example.test/', page = '1', options = {}) {
  const input = {
    form: { dataset: { page } }, value, defaultValue,
    matches: () => false,
    focus() { document.activeElement = this; },
  };
  const status = {};
  const warning = { textContent: '' };
  const links = (options.links ?? []).map((link, index) => ({
    ...link,
    get ownerDocument() { return document; },
    getBoundingClientRect: () => (options.wrapped && index === 1
      ? { left: 10, top: 50, width: 80, height: 30 } : { left: 10, top: index * 50, width: 80, height: 20 }),
    getClientRects: () => options.rects && index === 1 ? options.rects : options.wrapped && index === 1
      ? [{left:10,right:80,top:50,bottom:60},{left:10,right:60,top:70,bottom:80}]
      : [{ left:10, right:90, top:index*50, bottom:index*50+20 }],
    isConnected: !options.removed,
    closest: selector => options.closed ? null : { open:true },
    contains(hit) { return hit === this; },
  }));
  const document = {
    body: { matches: () => false },
    elementFromPoint: (x, y) => options.covered ? null : links.find(link => {
      return link.getClientRects().some(({left,right,top,bottom}) =>
        x >= left && x < right && y >= top && y < bottom);
    }),
    querySelectorAll(selector) {
      if (selector === '.repo-poll-warning') return options.repoWarnings ?? [];
      if (selector === 'details.cve-group[data-key]') return options.groups ?? [];
      if (!selector.includes('.repo-link')) return [];
      return links;
    },
    getElementById(id) {
      return { 'alert-search': input, 'alert-search-status': status, 'poll-warning': options.polling ? null : warning }[id];
    },
    addEventListener(type, fn, capture) {
      if (type === 'click') assert.equal(capture, true);
      this[type] = fn;
    },
  };
  const replacements = [];
  const history = {
    state: { selected: 12 },
    replaceState(state, title, url) {
      assert.equal(state, this.state);
      replacements.push(String(url));
      location.href = String(url);
    },
  };
  document.activeElement = options.focus ?? document.body;
  let signal;
  const navigation = {
    currentEntry: { id: 'source', key: options.key ?? 'slot' },
    activation: {
      navigationType: options.type ?? 'replace',
      from: { id: options.from ?? 'source', url: options.fromURL ?? href },
    },
    addEventListener(type, fn) { this[type] = fn; },
    removeEventListener(type, fn) { if (this[type] === fn) delete this[type]; },
  };
  const scrolls = [];
  const pageshow = [];
  const window = {
    navigation, scrollX: 0, scrollY: 250, innerWidth: 390, innerHeight: 740,
    scrollTo(x, y) { scrolls.push([x, y]); },
    addEventListener(type, fn) {
      if (type === 'pageshow') pageshow.push(fn);
      else this[type] = fn;
    },
  };
  const performance = {
    timeOrigin: options.timeOrigin ?? 1000,
    now: () => 200,
    getEntriesByType: () => [{ type: options.type ?? 'reload' }],
  };
  const sessionStorage = options.storage;
  let replaced;
  const location = {
    href,
    replace(url) {
      assert.equal(url, href.split('#')[0]);
      replaced = true;
      if (signal) navigation.navigate?.({ navigationType: 'replace', signal });
    },
  };
  const frames = [];
  const timers = [];
  runInNewContext(fragment, { window, history, location, sessionStorage });
  if (options.partial) {
    const atLoad = location.href;
    pageshow.forEach(fn => fn());
    return { atLoad, replacements };
  }
  runInNewContext(script, {
    document, window, history, location, URL, performance, sessionStorage,
    event: { stopPropagation() {} }, navigator: { clipboard: options.clipboard },
    setTimeout: fn => timers.push(fn), requestAnimationFrame: fn => frames.push(fn),
  });
  document.DOMContentLoaded();
  pageshow.forEach(fn => fn({ persisted: options.persisted ?? false }));
  if (options.lateFocus) document.activeElement = options.lateFocus;
  frames.forEach(fn => fn());
  function click(selector, nextSignal = {}) {
    signal = nextSignal;
    replaced = false;
    const event = {
      target: { closest: selectors => selectors.split(/\s*,\s*/).includes(selector) },
      preventDefault() { this.prevented = true; },
      stopPropagation() { this.stopped = true; },
    };
    document.click?.(event);
    assert.equal(event.prevented, event.stopped);
    if (replaced) assert.equal(event.stopped, true, 'suppress the inline reload');
    if (!event.prevented && signal) navigation.navigate?.({ navigationType: 'reload', signal });
    timers.splice(0).forEach(fn => fn());
    return Boolean(event.stopped && !replaced);
  }
  return { document, input, status, click, replacements, scrolls, window, warning };
}

test('CVE CSV merges Dependabot URLs only within the same owner and repository', async () => {
  let csv;
  const clipboard = { async writeText(text) { csv = text; } };
  const { window } = fixture('', '', undefined, '1', { clipboard });
  const first = 'https://github.com/testorg/shared';
  const second = 'https://github.com/org/shared';
  function row(repoUrl, number) {
    return { dataset: { repo: 'shared', repoUrl, dependabotUrl: repoUrl + '/security/dependabot/' + number } };
  }
  const rows = [row(first, 1), row(second, 1), row(first, 2)];
  const status = { textContent: '' };
  const details = {
    dataset: { key: 'cve:CVE-2026-1234:pkg' },
    querySelector: selector => selector === '.csv-status' ? status : null,
    querySelectorAll: selector => selector === 'tbody tr[data-repo]' ? rows : [],
  };
  await window.__copyGroupCSV({
    textContent: 'CSVコピー',
    closest: selector => selector === 'details' ? details : null,
  });
  assert.deepEqual(csv.split('\n').slice(1), [
    `shared,,${first},,,${first}/security/dependabot/1 ${first}/security/dependabot/2,`,
    `shared,,${second},,,${second}/security/dependabot/1,`,
  ]);
});

test('each repository poll describes the reset locally, even during global polling', () => {
  assert.match(html, /id="repo-poll-warning-{{\$index}}" class="field-hint repo-poll-warning"><\/span>(?:(?!<\/div>)[\s\S])*?<form method="POST" action="\/api\/poll\/repo"/);
  for (const polling of [false, true]) {
    for (const edit of ['draft', '']) {
      const repoWarnings = [0, 1].map(i => ({
        id: 'repo-poll-warning-' + i, textContent: '',
        button: { setAttribute(name, value) { this[name] = value; } },
        parentElement: { querySelector: selector => {
          assert.equal(selector, 'form[action="/api/poll/repo"] button');
          return repoWarnings[i].button;
        } },
      }));
      const { document, input } = fixture('demo', 'demo', undefined, '1', { repoWarnings, polling });
      for (const hint of repoWarnings) assert.equal(hint.textContent, '');
      input.value = edit;
      document.input({ target: input });
      for (const hint of repoWarnings) {
        assert.equal(hint.button['aria-describedby'], hint.id);
        assert.match(hint.textContent, /取得.*未送信.*検索.*リセット/);
        assert.ok(!hint.textContent.includes('draft'));
      }
      input.value = 'demo';
      document.input({ target: input });
      for (const hint of repoWarnings) assert.equal(hint.textContent, '');
      fixture(edit, 'demo', undefined, '1', { repoWarnings, polling });
      for (const hint of repoWarnings) assert.match(hint.textContent, /リセット/);
    }
  }
});

test('global poll warns before leaving edited searches without blocking submission', () => {
  assert.match(html, /<form method="POST" action="\/api\/poll"[^>]*>\s*<button[^>]*aria-describedby="poll-warning"/);
  assert.match(html, /id="poll-warning" role="status"/);
  for (const [original, edit] of [['', 'new'], ['demo', 'draft'], ['demo', '']]) {
    const { document, input, warning, click } = fixture(original, original);
    assert.equal(warning.textContent, '');
    input.value = edit;
    document.input({ target: input });
    assert.match(warning.textContent, /今すぐ取得.*未送信.*検索.*リセット/);
    assert.equal(click('button[type=submit]'), false);
    assert.equal(input.value, edit);
    assert.equal(document.activeElement, document.body);
    assert.equal(fixture(edit, original).warning.textContent, warning.textContent, 'history restoration');
    input.value = original;
    document.input({ target: input });
    assert.equal(warning.textContent, '');
  }
});

test('dashboard toggles preserve other pages and views within the 25-group limit', () => {
  const saved = new Map();
  const storage = {
    getItem: key => saved.get(key),
    setItem: (key, value) => saved.set(key, value),
    removeItem: key => saved.delete(key),
  };
  function load(view, page) {
    const key = view === 'repo' ? 'repo:org/r' + page : 'cve:CVE-2026-100' + page + ':pkg';
    const group = {
      dataset: { key }, open: false,
      addEventListener(type, fn) { this[type] = fn; },
    };
    const { window } = fixture('', '', 'https://example.test/?view=' + view + '&page=' + page, String(page),
      { storage, groups: [group] });
    group.leave = () => window.pagehide();
    if (group.open) group.toggle(); // Native details queues toggle on restoration.
    return group;
  }
  function change(group, open) {
    group.open = open;
    group.toggle();
  }
  for (const view of ['cve', 'repo']) {
    change(load(view, 1), true);
    assert.equal(load(view, 2).open, false);
    assert.equal(load(view, 1).open, true);
    change(load(view, 2), true);
    assert.equal(load(view, 1).open, true, view + ' after opening another page');
    assert.equal(load(view, 2).open, true, view + ' after automatic restoration');
    change(load(view, 2), false);
    assert.equal(load(view, 2).open, false);
    assert.equal(load(view, 1).open, true, view + ' after closing another page');
    // History navigation can hide the document before the queued toggle is delivered.
    const pending = load(view, 2);
    pending.open = true;
    pending.leave();
    const restored = load(view, 2);
    assert.equal(restored.open, true, view + ' pending open on departure');
    restored.open = false;
    restored.leave();
    assert.equal(load(view, 2).open, false, view + ' pending close on departure');
    assert.equal(load(view, 1).open, true, view + ' other page survives departure');
  }
  assert.equal(load('cve', 1).open, true, 'switching back from repository view');
  saved.clear();
  for (let i = 1; i <= 25; i++) change(load('repo', i), true);
  const beforeRestore = saved.get('openDetails');
  assert.equal(load('repo', 1).open, true);
  assert.equal(saved.get('openDetails'), beforeRestore, 'restoration preserves opening order');
  change(load('repo', 26), true);
  assert.equal(JSON.parse(saved.get('openDetails')).length, 25);
  assert.equal(load('repo', 1).open, false);
  assert.equal(load('repo', 26).open, true);
});

for (const view of ['cve', 'repo']) {
  test(view + ' back from detail resumes on the visible alert without changing history scroll', () => {
    const url = 'https://example.test/?view=' + view;
    const data = new Map();
    const storage = {
      setItem: (k, v) => data.set(k, v),
      getItem: k => data.get(k),
      removeItem: k => data.delete(k),
    };
    const focused = [];
    const link = id => ({
      matches: selector => selector === 'a.repo-link',
      getAttribute: () => '/alerts/' + id,
      focus(options) { focused.push([id, options?.preventScroll]); },
    });
    const back = { storage, type: 'traverse', fromURL: 'https://example.test/alerts/7', links: [link(8), link(7)] };
    function visit(options) {
      focused.length = 0;
      fixture('draft', '', url, '1', { storage, focus: link(7) }).window.pagehide();
      assert.ok(!JSON.stringify([...data]).includes('draft'));
      const restored = fixture('', '', url, '1', { ...back, ...options });
      assert.deepEqual(restored.scrolls, []);
    }
    visit();
    assert.deepEqual(focused, [[7, true]]);
    fixture('', '', url, '1', back);
    assert.equal(focused.length, 1, 'consume once');
    visit({wrapped:true});
    assert.deepEqual(focused, [[7,true]], 'line fragment centers, not the gap');
    visit({rects:[{left:-12,right:10,top:50,bottom:60}]});
    assert.deepEqual(focused, [[7,true]], 'visible portion of clipped line');
    for (const options of [{closed:true}, {removed:true}, {rects:[{left:-20,right:-10,top:50,bottom:60}]},
      {rects:[{left:10,right:10,top:50,bottom:60}]}]) {
      visit(options);
      assert.deepEqual(focused, []);
    }
    for (const options of [{ links: [link(8)] }, { focus: {} }, { lateFocus: {} },
      { covered: true }, { persisted: true }, { key: 'other' }, { type: 'reload' },
      { fromURL: 'https://example.test/alerts/8' }]) {
      visit(options);
      assert.deepEqual(focused, []);
    }
  });

  test(view + ' refresh restores the detail selected at pagehide after reordering', () => {
    const url = 'https://example.test/?view=' + view;
    const focused = [];
    const scrolled = [];
    function link(id) {
      return {
        matches: selector => selector.includes('.repo-link'),
        getAttribute: name => name === 'href' ? '/alerts/' + id : null,
        focus() {
          this.ownerDocument.activeElement = this;
          focused.push(id);
        },
        scrollIntoView(options) { scrolled.push([id, options.block]); },
      };
    }
    const data = new Map();
    const storage = {
      setItem: (k, v) => data.set(k, v),
      getItem: k => data.get(k),
      removeItem: k => data.delete(k),
    };
    const links = [link(12), link(1)];
    function refresh(options = {}, moved = false, signal = {}) {
      focused.length = 0;
      const old = fixture('', '', url, '1', { storage, focus: link(1), timeOrigin: 900 });
      old.click('#toast-container button.toast-btn', signal);
      if (moved) old.document.activeElement = old.input;
      old.window.pagehide();
      fixture('', '', url, '1', { storage, links, ...options });
    }
    refresh();
    assert.deepEqual(focused, [1]);
    assert.deepEqual(scrolled, [[1, 'center']]);
    fixture('', '', url, '1', { storage, links });
    assert.deepEqual(focused, [1], 'restore only once');
    // A partial response never registered the pageshow handler. The old page hid at 1100.
    for (const timeOrigin of [1000, 1100, 1101, 1200]) {
      refresh({ timeOrigin });
      assert.deepEqual(focused, [1], 'explicit refresh must survive clock rounding');
      refresh({ timeOrigin, type: 'reload' });
      assert.deepEqual(focused, [], 'a later or indistinguishable reload must ignore stale focus');
      assert.equal(data.has('dashboardRefreshLink'), false);
    }
    data.set('dashboardRefreshLink', JSON.stringify({ page: url, link: '/alerts/1' }));
    fixture('', '', url, '1', { storage, links });
    assert.deepEqual(focused, [], 'ignore records saved without an originating entry');
    for (const options of [{ links: [link(12)] }, { focus: {} }, { lateFocus: {} },
      { type: 'navigate' }, { type: 'back_forward' }, { type: 'traverse' },
      { from: 'other' }, { fromURL: url + '&other' }]) {
      refresh(options);
      assert.deepEqual(focused, []);
    }
    refresh({}, true);
    assert.deepEqual(focused, []);
    const fromURL = url + '#results';
    const source = fixture('', '', fromURL, '1', { storage });
    source.click('#dashboard-refresh');
    source.window.pagehide();
    const updated = fixture('', '', url, '1', { storage, fromURL });
    assert.deepEqual(updated.replacements, [fromURL]);
    assert.deepEqual(updated.scrolls, [[0, 250]]);
    const skip = url + '#main-content';
    for (const cutBeforeHead of [false, true]) {
      const old = fixture('', '', skip, '1', { storage, focus: link(1) });
      old.click('#toast-container button.toast-btn');
      old.window.pagehide();
      if (!cutBeforeHead) {
        const partial = fixture('', '', url, '1', { storage, fromURL: skip, partial: true });
        assert.equal(partial.atLoad, skip, 'the skip target must be present before pageshow');
        assert.deepEqual(partial.replacements, [skip]);
      }
      const retry = fixture('', '', cutBeforeHead ? url : skip, '1', {
        storage, links, type: 'reload', from: 'partial',
      });
      assert.deepEqual(retry.replacements, cutBeforeHead ? [skip] : []);
      assert.deepEqual(retry.scrolls, []);
      assert.deepEqual(focused, [], 'reloading a partial document must never restore the old ID');
    }
    for (const options of [{ key: 'another' }, { type: 'traverse' }, { type: 'reload', from: 'source' }]) {
      const old = fixture('', '', skip, '1', { storage });
      old.click('#dashboard-refresh');
      old.window.pagehide();
      const other = fixture('', '', url, '1', { storage, from: 'partial', type: 'reload', ...options });
      assert.deepEqual(other.replacements, []);
    }
    for (const signal of [null, { aborted: true }]) {
      refresh({}, false, signal);
      assert.deepEqual(focused, []);
    }
    for (const selector of ['#dashboard-refresh', '#toast-container button.toast-btn']) {
      focused.length = 0;
      scrolled.length = 0;
      const old = fixture('', '', url, '1', { storage, timeOrigin: 900 });
      old.click(selector);
      old.document.activeElement = link(12);
      old.window.pagehide();
      fixture('', '', url, '1', { storage, links });
      assert.deepEqual(focused, [12]);
      assert.deepEqual(scrolled, [[12, 'center']]);
    }
  });
}

for (const selector of ['#dashboard-refresh', '#toast-container button.toast-btn']) {
  test(selector + ' protects edits after Tab and allows unchanged searches', () => {
    for (const [value, original] of [['sample', ''], ['', 'sample'], ['draft', 'sample']]) {
      const { document, input, status, click } = fixture(value, original);
      assert.equal(click(selector), true);
      assert.equal(input.value, value);
      assert.equal(document.activeElement, input);
      assert.match(status.textContent, /「検索」/);
      input.value = original;
      assert.equal(click(selector), false);
    }
  });
}

test('search submit and log links remain available with edits', () => {
  const { click } = fixture('draft', '');
  assert.equal(click('button[type=submit]'), false);
  assert.equal(click('#toast-container a.toast-btn'), false);
});

test('refresh follows the displayed page through shrinkage and regrowth', () => {
  for (const view of ['cve', 'repo']) {
    const url = new URL('https://example.test/?q=a%2Bb+%26+c&tag=x&tag=y#results');
    url.searchParams.set('view', view);
    let href = url.href;
    assert.deepEqual(fixture('', '', href).replacements, []);
    url.searchParams.set('page', '5');
    href = url.href;
    for (const page of ['5', '2', '1', '1']) {
      const { replacements } = fixture('', '', href, page);
      url.searchParams.set('page', page);
      assert.deepEqual(replacements, href === url.href ? [] : [url.href]);
      href = replacements[0] ?? href;
    }
  }
});

test('same-package groups without advisory IDs restore only the selected alert', () => {
  const saved = new Map([['openDetails', JSON.stringify(['cve::shared'])]]);
  const storage = {
    getItem: key => saved.get(key),
    setItem: (key, value) => saved.set(key, value),
    removeItem: key => saved.delete(key),
  };
  function load(...ids) {
    const groups = ids.map(id => ({
      dataset: { key: 'cve::shared' }, open: false,
      querySelector(selector) {
        assert.equal(selector, 'a.repo-link');
        return { getAttribute: name => name === 'href' ? `/alerts/${id}` : null };
      },
      addEventListener(type, fn) { this[type] = fn; },
    }));
    fixture('', '', undefined, '1', { storage, groups });
    return groups;
  }
  const [first, second] = load(1, 2);
  assert.equal(first.open || second.open, false, 'ignore ambiguous legacy key');
  first.open = true;
  first.toggle();
  assert.equal(load(2)[0].open, false);
  const reordered = load(2, 1);
  assert.deepEqual(reordered.map(group => group.open), [false, true]);
  reordered[1].open = false;
  reordered[1].toggle();
  assert.deepEqual(load(1, 2).map(group => group.open), [false, false]);
});
