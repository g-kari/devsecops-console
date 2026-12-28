import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { runInNewContext } from 'node:vm';

const html = readFileSync(new URL('../internal/web/templates/dashboard.html', import.meta.url), 'utf8');
const script = html.match(/<script id="repo-poll-script">([\s\S]*?)<\/script>/)?.[1];
assert.ok(script, 'repository poll script missing');
const origin = 'https://example.test';

function dashboard(storage, id, from, type = 'push', redirects = 1) {
  const status = { textContent: '' };
  const window = new EventTarget();
  window.navigation = Object.assign(new EventTarget(), {
    currentEntry: { id }, activation: { from: { id: from }, navigationType: type },
  });
  runInNewContext(script, {
    window, document: { getElementById: id => id === 'repo-poll-status' ? status : null },
    location: { origin, href: origin + '/?view=repo' },
    performance: { getEntriesByType: () => [{ redirectCount: redirects }] },
    sessionStorage: {
      getItem: key => storage.get(key) ?? null,
      setItem: (key, value) => storage.set(key, value),
      removeItem: key => storage.delete(key),
    },
  });
  window.dispatchEvent(new Event('pageshow'));
  return {
    status,
    hide: () => window.dispatchEvent(new Event('pagehide')),
    submit(owner, path = '/api/poll/repo') {
      const controller = new AbortController();
      window.navigation.dispatchEvent(Object.assign(new Event('navigate'), {
        destination: { url: origin + path }, signal: controller.signal,
        formData: owner ? new Map([['owner', owner], ['repo', 'shared']]) : null,
      }));
      return controller;
    },
  };
}

test('only the redirected dashboard announces the submitted repository', () => {
  assert.match(html, /id="repo-poll-status" role="status" aria-atomic="true"/);
  const storage = new Map();
  const first = dashboard(storage, 'a');
  first.submit('org');
  assert.equal(first.status.textContent, '');
  first.hide();
  const second = dashboard(storage, 'b', 'a');
  assert.equal(second.status.textContent, 'org/shared の取得依頼を受け付けました');
  second.submit('testorg');
  assert.equal(second.status.textContent, '');
  second.hide();
  const third = dashboard(storage, 'c', 'b');
  assert.equal(third.status.textContent, 'testorg/shared の取得依頼を受け付けました');
  third.hide();
  assert.equal(third.status.textContent, '');
  assert.equal(storage.size, 0);
});

test('a subsequent navigation supersedes the pending repository before pagehide', () => {
  for (const [owner, path] of [[null, '/settings'], ['org', '/api/poll']]) {
    const storage = new Map();
    const page = dashboard(storage, 'a');
    page.submit('testorg');
    page.submit(owner, path);
    page.hide();
    assert.equal(storage.size, 0, path);
    assert.equal(dashboard(storage, 'b', 'a').status.textContent, '', path);
  }
});

test('no receipt on abort, other tab, reload, history, unexpected redirect count or global poll', () => {
  const storage = new Map();
  const page = dashboard(storage, 'a');
  page.submit('org').abort();
  page.hide();
  assert.equal(storage.size, 0);
  page.submit('org');
  page.hide();
  for (const args of [['other'], ['a', 'reload'], ['a', 'traverse'], ['a', 'push', 0], ['a', 'push', 2]]) {
    assert.equal(dashboard(new Map(storage), 'b', ...args).status.textContent, '', args.join('/'));
  }
  const next = dashboard(storage, 'b', 'a');
  next.submit('org', '/api/poll');
  next.hide();
  assert.equal(dashboard(storage, 'c', 'b').status.textContent, '');
});
