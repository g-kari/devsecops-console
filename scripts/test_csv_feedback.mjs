import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { runInNewContext } from 'node:vm';

const html = readFileSync(new URL('../internal/web/templates/dashboard.html', import.meta.url), 'utf8');
const script = html.match(/window\.__copyGroupCSV =[\s\S]*?(?=<\/script>)/)[0];

function fixture() {
  const calls = [];
  const timers = new Map();
  let now = 0;
  const navigator = { clipboard: {
    writeText: csv => new Promise((resolve, reject) => calls.push({ csv, resolve, reject })),
  } };
  const window = {};
  runInNewContext(script, {
    window, navigator, event: { stopPropagation() {} },
    setTimeout(fn, ms) { timers.set(fn, now + ms); return fn; },
    clearTimeout(fn) { timers.delete(fn); },
  });
  function button(repo, alertTarget) {
    const status = { textContent: '' };
    const details = {
      dataset: { key: alertTarget ? 'cve::shared' : 'repo:' + repo },
      querySelectorAll: () => [{ dataset: { repo, branch: 'main' } }],
      querySelector: selector => {
        if (selector === '.csv-status') return status;
        if (selector === '.csv-alert-target' && alertTarget) return { textContent: alertTarget };
        return null;
      },
    };
    return { textContent: 'CSVコピー', status, closest: () => details };
  }
  function tick(ms) {
    now += ms;
    for (const [fn, due] of timers) {
      if (due <= now) { timers.delete(fn); fn(); }
    }
  }
  return { copy: window.__copyGroupCSV, navigator, calls, tick, button, a: button('one/shared'), b: button('two/shared') };
}

test('feedback distinguishes alerts for the same package without advisory IDs', async () => {
  const { copy, calls, tick, button } = fixture();
  const a = button('org/app', 'org/app、shared、アラート #7');
  const b = button('org/app', 'org/app、shared、アラート #8');
  const pending = [copy(a), copy(b)];
  calls[0].resolve();
  calls[1].reject(new DOMException('denied', 'NotAllowedError'));
  await Promise.all(pending);
  assert.equal(a.status.textContent, 'org/app、shared、アラート #7 CSVコピー済み');
  assert.equal(b.status.textContent, 'org/app、shared、アラート #8 CSVコピー失敗');
  tick(1500);
  assert.equal(a.status.textContent, '');
  assert.equal(b.status.textContent, '');
});

test('both summaries provide an atomic status for CSV feedback', () => {
  const summaries = html.match(/<summary class="cve-summary">[\s\S]*?<\/summary>/g);
  assert.equal(summaries.length, 2);
  for (const summary of summaries) assert.match(summary, /class="assistive csv-status" role="status" aria-atomic="true"/);
});

test('rapid successes restore the original action only after the latest timer', async () => {
  const { copy, calls, tick, a } = fixture();
  for (let i = 0; i < 2; i++) {
    const done = copy(a);
    calls[i].resolve();
    await done;
    tick(120);
  }
  tick(1260);
  assert.equal(a.textContent, 'コピー済み');
  tick(120);
  assert.equal(a.textContent, 'CSVコピー');
  assert.equal(a.status.textContent, '');
});

test('a denial replaces success, survives its timer and allows retry', async () => {
  const { copy, calls, tick, a } = fixture();
  let done = copy(a);
  calls[0].resolve();
  await done;
  tick(120);
  done = copy(a);
  assert.notEqual(a.textContent, 'コピー済み');
  calls[1].reject(new DOMException('denied', 'NotAllowedError'));
  await done;
  tick(1380);
  assert.equal(a.textContent, 'コピー失敗');
  assert.match(a.status.textContent, /one\/shared.*コピー失敗/);
  done = copy(a);
  calls[2].resolve();
  await done;
  assert.equal(a.textContent, 'コピー済み');
  tick(1500);
  assert.equal(a.textContent, 'CSVコピー');
});

for (const success of [true, false]) {
  test('late result cannot overwrite newer success=' + success + ' or another group', async () => {
    const { copy, calls, tick, a, b } = fixture();
    const first = copy(a);
    const second = copy(a);
    const other = copy(b);
    calls[2].resolve();
    success ? calls[1].resolve() : calls[1].reject(new Error());
    await Promise.all([second, other]);
    tick(500);
    success ? calls[0].reject(new Error()) : calls[0].resolve();
    await first;
    assert.equal(a.textContent, success ? 'コピー済み' : 'コピー失敗');
    assert.equal(b.textContent, 'コピー済み');
    assert.match(b.status.textContent, /two\/shared.*コピー済み/);
    assert.match(calls[2].csv, /\ntwo\/shared,,,main,,,$/);
    tick(1000);
    assert.equal(a.textContent, 'CSVコピー');
    assert.equal(b.textContent, 'CSVコピー');
  });
}

test('unavailable clipboard and synchronous exceptions are recoverable', async () => {
  const { copy, navigator, tick, a } = fixture();
  for (const clipboard of [undefined, { writeText() { throw new Error('denied'); } }]) {
    navigator.clipboard = clipboard;
    await copy(a);
    assert.equal(a.textContent, 'コピー失敗');
    tick(1500);
    assert.equal(a.textContent, 'CSVコピー');
  }
});
