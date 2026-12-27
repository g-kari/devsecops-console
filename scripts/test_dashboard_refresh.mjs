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

function fixture(value, defaultValue, href = 'https://example.test/', page = '1') {
  const input = { form: { dataset: { page } }, value, defaultValue, focus() { document.activeElement = this; } };
  const status = {};
  const document = {
    querySelectorAll() { return []; },
    getElementById(id) { return { 'alert-search': input, 'alert-search-status': status }[id]; },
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
    },
  };
  runInNewContext(script, { document, window: {}, history, location: { href }, URL });
  document.DOMContentLoaded();
  function click(selector) {
    const event = {
      target: { closest: selectors => selectors.split(/\s*,\s*/).includes(selector) },
      preventDefault() { this.prevented = true; },
      stopPropagation() { this.stopped = true; },
    };
    document.click?.(event);
    assert.equal(event.prevented, event.stopped);
    return Boolean(event.stopped);
  }
  return { document, input, status, click, replacements };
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
