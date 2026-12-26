import { interaction } from './interaction.js';
import { expect } from 'storybook/test';
import initMembers, { initSettings } from 'virtual:settings-members';

export default { id: 'members', title: '画面例/設定' };

export const Approvers = {
  name: '複数の承認者',
  render: () => {
    const form = document.createElement('form');
    form.onsubmit = event => event.preventDefault();
    form.innerHTML = `
      <h1>Slack の設定</h1>
      <p class="finding-notice">架空の ID で追加と削除を試せます。入力内容は送信・保存されません。</p>
      <fieldset class="settings-members">
        <legend>承認許可ユーザー</legend>
        <p class="field-hint" id="approver-hint">Slack User IDを1行に1人ずつ入力します。カンマ区切りの貼り付けもできます。同じIDは1人として数えます。</p>
        <div data-members>${['U111', 'U222', ''].map(id => `
          <div class="settings-member">
            <label>Slack User ID<input type="text" name="slack_allowed_user_ids" value="${id}" aria-describedby="approver-hint"></label>
            <button type="button" class="btn btn-ghost btn-sm" data-remove-member hidden>削除</button>
          </div>`).join('')}
        </div>
        <button type="button" class="btn btn-ghost btn-sm" data-add-member hidden>承認者を追加</button>
        <p class="field-hint" role="status" data-member-count></p>
        <label><input type="checkbox" name="slack_allow_all" value="true">全員に承認を許可する（すべてのIDを削除した場合のみ）</label>
      </fieldset>
      <button type="reset" class="btn btn-ghost interactive-scale">元に戻す</button>`;
    initMembers(form);
    return form;
  },
  play: interaction(async ({ canvas, userEvent }) => {
    const count = canvas.getByRole('status');
    const allowAll = canvas.getByRole('checkbox', { name: /全員に承認を許可する/ });
    await expect(allowAll).toBeDisabled();
    await userEvent.click(canvas.getByRole('button', { name: '承認者を追加' }));
    const added = canvas.getByRole('textbox', { name: 'Slack User ID 4' });
    await expect(added).toHaveFocus();
    await userEvent.type(added, 'U333,U111');
    await expect(count).toHaveTextContent('指定した承認者 3人');
    await userEvent.click(canvas.getByRole('button', { name: '4行目を削除' }));
    await expect(count).toHaveTextContent('指定した承認者 2人');
    await userEvent.clear(canvas.getByRole('textbox', { name: 'Slack User ID 1' }));
    await userEvent.clear(canvas.getByRole('textbox', { name: 'Slack User ID 2' }));
    await expect(allowAll).toBeRequired();
    await expect(allowAll).not.toBeChecked();
    await userEvent.click(canvas.getByRole('button', { name: '元に戻す' }));
    await expect(await canvas.findByText('指定した承認者 2人')).toBeVisible();
    await expect(allowAll).toBeDisabled();
  }),
};

export const Directory = {
  name: '設定を探して切り替える',
  render: (_, { abortSignal }) => {
    const page = document.createElement('div');
    page.className = 'settings-page';
    page.innerHTML = `
      <header class="settings-heading"><h1>設定</h1></header>
      <div class="settings-workspace">
        <nav class="settings-directory" aria-label="設定項目">
          <div class="settings-search" hidden>
            <label for="settings-search">設定を探す</label>
            <input type="search" id="settings-search" aria-controls="settings-links" placeholder="例　承認者、配色" autocomplete="off">
            <button type="button" class="btn btn-ghost" aria-controls="settings-links">項目一覧</button>
            <span role="status"></span>
          </div>
          <div id="settings-links">
            <div><strong>監視と取得</strong><a href="#monitor-targets">監視対象</a></div>
            <div><strong>通知と承認</strong><a href="#slack-settings" data-terms="チャンネルID 通知先">Slack・承認者</a></div>
            <div><strong>共通</strong>
              <a href="#settings-all">すべての設定を表示</a>
              <a href="#settings-save">保存・取り消し</a>
            </div>
          </div>
        </nav>
        <div class="settings-content" id="settings-all" tabindex="-1">
          <section class="card" id="monitor-targets" tabindex="-1">
            <h2>監視対象 <span class="badge badge-info">2件</span></h2>
            <div class="settings-list-filter" hidden>
              <label for="filter-targets">監視対象を名前で絞り込む</label>
              <input type="search" id="filter-targets" aria-controls="list-targets">
              <span role="status"></span>
            </div>
            <ul class="settings-list" id="list-targets">
              <li class="settings-entry"><strong>example / api</strong></li>
              <li class="settings-entry"><strong>example / worker</strong></li>
            </ul>
          </section>
          <form class="settings-general">
            <section class="card" id="slack-settings" tabindex="-1">
              <h2>Slack</h2>
              <div class="field"><label for="channel">チャンネルID</label><input type="text" id="channel"></div>
            </section>
            <div class="input-row" id="settings-save" tabindex="-1">
              <button type="reset" class="btn btn-ghost">変更を取り消す</button>
              <span class="field-hint">入力した内容は送信・保存されません。</span>
            </div>
          </form>
        </div>
      </div>`;
    page.querySelector('form').onsubmit = event => event.preventDefault();
    initSettings(page, undefined, abortSignal);
    return page;
  },
  play: interaction(async ({ canvas, userEvent }) => {
    const search = canvas.getByRole('searchbox', { name: '設定を探す' });
    const filter = canvas.getByRole('searchbox', { name: '監視対象を名前で絞り込む' });
    await userEvent.type(filter, 'EXAMPLE/api');
    await expect(canvas.getByText('example / worker')).not.toBeVisible();
    await expect(canvas.getByText('1件 / 2件')).toBeVisible();
    await userEvent.type(search, 'xxx');
    await expect(canvas.getByText(/該当する設定はありません/)).toBeVisible();
    await userEvent.keyboard('{Escape}');
    await expect(search).toHaveValue('');
    await userEvent.type(search, 'slack 通知先{Enter}');
    const channel = canvas.getByRole('textbox', { name: 'チャンネルID' });
    await userEvent.type(channel, 'C123');
    await expect(filter).not.toBeVisible();
    await userEvent.type(search, '監視対象{Enter}');
    await expect(channel).not.toBeVisible();
    await expect(filter).toHaveValue('EXAMPLE/api');
    await userEvent.type(search, 'すべて{Enter}');
    await expect(channel).toBeVisible();
    await expect(channel).toHaveValue('C123');
    await userEvent.click(canvas.getByRole('button', { name: '変更を取り消す' }));
    await expect(channel).toHaveValue('');
    search.setAttribute('data-directory-ready', '');
  }),
};
