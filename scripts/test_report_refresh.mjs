import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { runInNewContext } from 'node:vm';

const html = readFileSync(new URL('../internal/web/templates/vulnerability_report.html', import.meta.url), 'utf8');
const marker = '<script id="report-refresh-script">';
const start = html.indexOf(marker);
assert.notEqual(start, -1);
assert.equal(html.lastIndexOf(marker), start);
const end = html.indexOf('</script>', start);
assert.ok(end > start + marker.length);

function fixture() {
  const input = { value: '30', defaultValue: '30' };
  const repo = { value: 'org/demo', defaultValue: 'org/demo' };
  const form = {
    querySelectorAll(selector) { assert.equal(selector, 'input'); return [input, repo]; },
    contains: node => node === input,
    addEventListener(type, handler) { this[type] = handler; },
  };
  const status = {};
  const document = {
    body: {},
    getElementById(id) { return { 'report-filters': form, 'report-refresh-status': status }[id]; },
  };
  const window = {
    loads: 0,
    location: { reload() { window.loads++; } },
    setTimeout(fn, ms) { assert.equal(ms, 3000); this.next = fn; return fn; },
    clearTimeout(fn) { assert.equal(fn, this.next); this.next = null; },
  };
  runInNewContext(html.slice(start + marker.length, end), { document, window });
  return { input, repo, form, document, window, status };
}

test('refresh guidance offers manual search until the auto-refresh script runs', () => {
  const manual = html.match(/<p id="report-refresh-status" role="status"[^>]*>([^<]+)<\/p>/);
  assert.ok(manual);
  assert.equal(html.match(/id="report-refresh-status"/g).length, 1);
  assert.ok(manual.index > html.indexOf('id="report-results"') && manual.index < html.indexOf('<article'));
  assert.match(manual[1], /RSSを更新中/);
  assert.match(manual[1], /「検索」.*最新/);
  assert.doesNotMatch(manual[1], /自動更新/);

  const { status, window } = fixture();
  assert.equal(typeof window.next, 'function');
  assert.match(status.textContent, /フォーカス.*自動更新.*再開/);
  assert.match(status.textContent, /RSSを更新中.*「検索」/);
});

test('reload restores the Tab starting point only for visible, unattended report results', () => {
  const script = html.match(/<script id="report-results-script">([\s\S]*?)<\/script>/);
  assert.ok(script);
  for (const scenario of ['reload', 'back_forward', 'navigate', 'focused', 'selected', 'offscreen', 'no hash', 'persisted']) {
    const calls = [];
    const results = {
      getBoundingClientRect: () => ({ top: 0, bottom: scenario === 'offscreen' ? -1 : 40 }),
      focus(options) { assert.equal(this.tabIndex, -1); assert.equal(options.preventScroll, true); calls.push('focus'); },
      blur() { calls.push('blur'); },
      removeAttribute(name) { calls.push(name); },
    };
    const body = {};
    const document = {
      body, activeElement: scenario === 'focused' ? {} : body,
      getElementById(id) { assert.equal(id, 'report-results'); return results; },
    };
    const window = {
      innerHeight: 640,
      location: { hash: scenario === 'no hash' ? '' : '#report-results' },
      performance: { getEntriesByType: () => [{ type: ['navigate', 'back_forward'].includes(scenario) ? scenario : 'reload' }] },
      getSelection: () => ({ rangeCount: scenario === 'selected' ? 1 : 0 }),
      addEventListener(type, fn) { assert.equal(type, 'pageshow'); this.show = fn; },
    };
    runInNewContext(script[1], { document, window });
    window.show({ persisted: scenario === 'persisted' });
    assert.deepEqual(calls, scenario === 'reload' ? ['focus', 'blur', 'tabindex'] : [], scenario);
  }
});

test('history restoration without an input event preserves unsent filters after blur', () => {
  const { repo, document, window, status } = fixture();
  repo.value = '';
  document.activeElement = document.body;
  window.next();
  assert.equal(window.loads, 0);
  assert.equal(window.next, null);
  assert.match(status.textContent, /「検索」/);
});

test('history-restored filters show search guidance while a link retains focus', () => {
  for (const href of ['https://example.invalid/article', '?page=3']) {
    const { input, document, window, status } = fixture();
    input.value = '14';
    const link = { href };
    document.activeElement = link;
    window.next();
    assert.equal(window.loads, 0);
    assert.equal(document.activeElement, link);
    assert.equal(input.value, '14');
    assert.match(status.textContent, /「検索」/);
    assert.equal(window.next, null);
  }
});

test('idle page reloads after focus leaves unchanged filters', () => {
  const { input, document, window } = fixture();
  document.activeElement = input;
  window.next();
  assert.equal(window.loads, 0);
  document.activeElement = null;
  window.next();
  assert.equal(window.loads, 1);
});

test('Tab from unchanged filters to article and pagination links defers reload until focus clears', () => {
  const { input, document, window } = fixture();
  const article = { href: 'https://example.invalid/article' };
  const nextPage = { href: '?page=2' };
  for (const element of [input, article, nextPage, nextPage]) {
    document.activeElement = element;
    window.next();
    assert.equal(window.loads, 0);
  }
  document.activeElement = document.body;
  window.next();
  assert.equal(window.loads, 1);
});

test('editing stops the display timer even after leaving the field', () => {
  const { input, form, document, window, status } = fixture();
  document.activeElement = input;
  window.next();
  form.input();
  document.activeElement = null;
  assert.equal(window.next, null);
  assert.equal(window.loads, 0);
  assert.match(status.textContent, /「検索」/);
  assert.match(status.textContent, /更新中.*自動更新を停止/);
});

function reportDaysFixture() {
  const script = html.match(/<script id="report-days-script">([\s\S]*?)<\/script>/);
  assert.ok(script);
  const attributes = new Map();
  const days = {
    closest(selector) {
      assert.equal(selector, '.field');
      return { scrollIntoView() { assert.equal(error.hidden, false); } };
    },
    addEventListener(type, fn) { this[type] = fn; },
    setAttribute(name, value) { attributes.set(name, value); },
    removeAttribute(name) { attributes.delete(name); },
  };
  const error = { textContent: '', hidden: true };
  const form = { addEventListener(type, fn) { this[type] = fn; } };
  const document = {
    getElementById(id) { return { 'report-filters': form, 'report-days': days, 'report-days-error': error }[id]; },
  };
  runInNewContext(script[1], { document });
  return { form, days, error, attributes };
}

test('report days retains correction guidance after failed submission until valid', () => {
  const { days, error, attributes } = reportDaysFixture();
  days.validity = { valid: false };
  assert.equal(days.input, undefined);
  assert.equal(error.textContent, '');
  days.invalid();
  assert.equal(error.hidden, false);
  assert.equal(attributes.get('aria-invalid'), 'true');
  assert.match(error.textContent, /1〜90の整数/);
  days.input();
  assert.equal(error.hidden, false);
  assert.equal(attributes.get('aria-invalid'), 'true');
  assert.match(error.textContent, /1〜90の整数/);
  days.validity.valid = true;
  days.input();
  assert.equal(attributes.has('aria-invalid'), false);
  assert.equal(error.hidden, true);
  assert.equal(error.textContent, '');
  days.validity.valid = false;
  days.input();
  assert.equal(error.hidden, false);
});

test('report search submits integer days after correcting number input without changing other filters', () => {
  const { form, days } = reportDaysFixture();
  for (const raw of ['10.0', '1e1', '10', '1.5', '1e', '', '0', '91']) {
    days.valueAsNumber = raw ? Number(raw) : NaN;
    days.validity = { valid: ['10.0', '1e1', '10'].includes(raw) };
    const formData = new URLSearchParams({ days: raw, feed: 'sample', cve: 'CVE-2026-12345', repo: 'org/demo' });
    form.formdata({ formData });
    assert.deepEqual(Object.fromEntries(formData), {
      days: days.validity.valid ? '10' : raw, feed: 'sample', cve: 'CVE-2026-12345', repo: 'org/demo',
    }, raw);
  }
});

function checkFilterWarnings({ pagination, enabled }) {
  const script = html.match(/<script id="report-page-script">([\s\S]*?)<\/script>/);
  assert.ok(script);
  assert.match(html, /id="report-page-warning" hidden>[^<]*ページ[^<]*失われます[^<]*「検索」/);
  assert.match(html, /<nav id="report-pages" aria-label="記事のページ送り"/);
  const fields = ['30', 'example.invalid', 'CVE-2026-12345', 'org/demo'].map(defaultValue => ({ defaultValue, value: defaultValue }));
  const links = [{}, {}].map(link => ({
    setAttribute(name, value) { link[name] = value; },
    removeAttribute(name) { delete link[name]; },
    attributes: link,
  }));
  const form = {
    querySelectorAll(selector) { assert.equal(selector, 'input'); return fields; },
    addEventListener(type, handler) { this[type] = handler; },
  };
  const warning = pagination ? { hidden: true, id: 'report-page-warning' } : null;
  const manual = { hidden: true, id: 'report-manual-warning' };
  const button = {
    disabled: !enabled,
    setAttribute(name, value) { this[name] = value; },
    removeAttribute(name) { delete this[name]; },
  };
  const document = {
    getElementById(id) {
      return { 'report-filters': form, 'report-page-warning': warning,
        'report-manual-warning': manual, 'report-manual-refresh': button }[id];
    },
    querySelectorAll(selector) { assert.equal(selector, '#report-pages a'); return pagination ? links : []; },
  };
  const window = {
    addEventListener(type, handler) { this[type] = handler; },
    setTimeout(handler) { this.pending = handler; },
  };
  runInNewContext(script[1], { document, window });
  function check(dirty) {
    assert.equal(manual.hidden, !(dirty && enabled));
    assert.equal(button['aria-describedby'], dirty && enabled ? manual.id : undefined);
    if (!pagination) return;
    assert.equal(warning.hidden, !dirty);
    for (const link of links) assert.equal(link.attributes['aria-describedby'], dirty ? warning.id : undefined);
  }
  check(false);
  for (const field of fields) {
    for (const value of ['', '14', field.defaultValue]) {
      field.value = value;
      form.input();
      check(value !== field.defaultValue);
    }
  }
  window.pageshow();
  fields[1].value = '';
  window.pending();
  check(true);
  fields[1].value = fields[1].defaultValue;
  form.input();
  check(false);
}

test('pagination warns only for unsent edits, including cleared and history-restored filters', () => {
  checkFilterWarnings({ pagination: true, enabled: true });
  checkFilterWarnings({ pagination: true, enabled: false });
});

test('manual feed refresh warns about unsent filters even without pagination', () => {
  checkFilterWarnings({ pagination: false, enabled: true });
  assert.match(html, /<button id="report-manual-refresh" type="submit"/);
  assert.match(html, /id="report-manual-warning" hidden>[^<]*フィード[^<]*先頭[^<]*失われます[^<]*「検索」/);
});
