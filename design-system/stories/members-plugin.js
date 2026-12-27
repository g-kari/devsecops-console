// Share the template's DOM behavior without evaluating HTML or opening a server route.
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const source = fileURLToPath(new URL('../../internal/web/templates/settings.html', import.meta.url));
const moduleId = 'virtual:settings-members';

export default {
  name: 'console-settings-members',
  resolveId(id) {
    if (id === moduleId) return '\0' + id;
  },
  load(id) {
    if (id !== '\0' + moduleId) return;
    this.addWatchFile(source);
    const html = readFileSync(source, 'utf8');
    const script = html.match(/<script\b[^>]*\bid="settings-members-js"[^>]*>([\s\S]*?)<\/script>/)?.[1];
    const init = script?.match(/^\s*(function initMembers\(root\)\s*\{[\s\S]*\})\s*initMembers\(document\);\s*$/);
    if (!init) this.error('settings.html で承認者一覧の初期化処理を確認してください。');
    const directory = html.match(/<script\b[^>]*\bid="settings-directory-js"[^>]*>([\s\S]*?)<\/script>/)?.[1];
    const settings = directory?.match(/^\s*(function initSettings\(root, view, signal\)\s*\{[\s\S]*\})\s*initSettings\(document, window\);\s*$/);
    if (!settings) this.error('settings.html で設定一覧の初期化処理を確認してください。');
    return 'export default ' + init[1] + '\nexport ' + settings[1];
  },
};
