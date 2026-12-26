import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { runInNewContext } from 'node:vm';

const html = readFileSync(new URL('../internal/web/templates/settings.html', import.meta.url), 'utf8');
const script = [...html.matchAll(/<script>([\s\S]*?)<\/script>/g)]
  .find(([, code]) => code.includes('codex-auth-refresh'))[1];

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
