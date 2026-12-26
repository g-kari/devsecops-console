import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { runInNewContext } from 'node:vm';

const html = readFileSync(new URL('../internal/web/templates/dashboard.html', import.meta.url), 'utf8');
const script = html.match(/<script>([\s\S]*?)<\/script>/)[1];

function fixture(value, defaultValue) {
  const input = { value, defaultValue, focus() { document.activeElement = this; } };
  const status = {};
  const document = {
    getElementById(id) { return { 'alert-search': input, 'alert-search-status': status }[id]; },
    addEventListener(type, fn, capture) {
      if (type === 'click') assert.equal(capture, true);
      this[type] = fn;
    },
  };
  runInNewContext(script, { document, window: {} });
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
  return { document, input, status, click };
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
