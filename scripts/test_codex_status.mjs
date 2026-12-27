import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { runInNewContext } from 'node:vm';

const html = readFileSync(new URL('../internal/web/templates/settings.html', import.meta.url), 'utf8');
const marker = '<script id="codex-status-script">';
const start = html.indexOf(marker);
assert.notEqual(start, -1, 'missing Codex status script');
assert.equal(html.lastIndexOf(marker), start, 'duplicate Codex status script');
const end = html.indexOf('</script>', start + marker.length);
assert.ok(end > start, 'missing end of Codex status script');
const script = html.slice(start + marker.length, end);

for (const failed of [false, true]) {
  test('late Codex status cannot replace the latest check, latest failed: ' + failed, async () => {
    const pending = [];
    const badge = {};
    const button = { addEventListener(type, handler) { this[type] = handler; } };
    runInNewContext(script, {
      document: { getElementById: id => ({ 'codex-auth-status': badge, 'codex-auth-refresh': button })[id] },
      fetch() {
        const request = Promise.withResolvers();
        pending.push(request);
        return request.promise;
      },
    });
    const refresh = button.click();
    const success = { json: async () => ({ ok: true, message: 'ready' }) };
    if (failed) pending[1].reject(new Error());
    else pending[1].resolve(success);
    await refresh;
    assert.equal(badge.className, failed ? 'badge badge-warn' : 'badge badge-approved');
    assert.equal(badge.textContent, failed ? '認証状態を確認できません' : 'ready');
    const latest = { ...badge };
    if (failed) pending[0].resolve(success);
    else pending[0].reject(new Error());
    await new Promise(resolve => setImmediate(resolve));
    assert.deepEqual(badge, latest);
  });
}
