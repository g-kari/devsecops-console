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
  const input = {};
  const form = {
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
  return { input, form, document, window, status };
}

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
});
