import { expect } from 'storybook/test';
import initMembers from 'virtual:settings-members';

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
  play: async ({ canvas, userEvent }) => {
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
  },
};
