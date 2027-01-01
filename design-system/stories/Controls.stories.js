import { interaction } from './interaction.js';
import { expect } from 'storybook/test';

export default { id: 'controls', title: '部品/ボタンとフォーム' };

const actions = {
  '変更を保存': 'primary',
  '取り消す': 'ghost',
  '承認する': 'approve',
  '却下する': 'reject',
};

export const Button = {
  name: 'ボタン',
  argTypes: {
    action: { name: '操作', control: 'select', options: Object.keys(actions) },
    compact: { name: '小サイズ', control: 'boolean' },
    disabled: { name: '無効', control: 'boolean' },
  },
  args: { action: '変更を保存', compact: false, disabled: false },
  render: ({ action, compact, disabled }) => {
    const root = document.createElement('section');
    root.innerHTML = `
      <h1>ボタン</h1>
      <div class="finding-inline"><button type="button" class="btn interactive-scale"></button>
        <span role="status" class="text-muted">画面内の操作例です。</span></div>`;
    const button = root.querySelector('button');
    button.textContent = action;
    button.classList.add('btn-' + (Object.hasOwn(actions, action) ? actions[action] : 'ghost'));
    button.classList.toggle('btn-sm', compact);
    button.classList.toggle('btn-disabled', disabled);
    button.disabled = disabled;
    button.onclick = () => {
      root.querySelector('[role=status]').textContent = `「${action}」を選択しました。`;
    };
    return root;
  },
};

export const Keyboard = {
  name: '検索とキーボード操作',
  render: () => {
    const form = document.createElement('form');
    form.innerHTML = `
      <h1>検索条件</h1>
      <div class="finding-filter-grid">
        <div class="field finding-search-field">
          <label for="finding-q">検索</label>
          <input id="finding-q" type="text" maxlength="256" aria-describedby="search-hint">
          <p class="field-hint" id="search-hint">資産名やパッケージ名の一部を入力できます。</p>
        </div>
        <div class="field"><label for="severity">重要度</label>
          <select id="severity"><option>すべて</option><option>高</option><option>中</option><option>低</option></select>
        </div>
      </div>
      <div class="finding-filter-actions">
        <button type="submit" class="btn btn-primary interactive-scale">検索する</button>
        <button type="reset" class="btn btn-ghost interactive-scale">条件をリセット</button>
        <span role="status" class="text-muted">Tab キーでフォーカスの位置を確認できます。</span>
      </div>
      <p>資産台帳では、検索欄の下の「詳細条件」に適用中の条件数と表示件数が並びます。Tab で移動し、Enter で開くと省略された値も全文を確認・変更できます。「条件をリセット」で全件に戻ります。</p>`;
    const status = form.querySelector('[role=status]');
    form.onsubmit = event => {
      event.preventDefault();
      const term = form.querySelector('input').value.trim();
      status.textContent = `検索語「${term || '指定なし'}」／ 重要度「${form.querySelector('select').value}」`;
    };
    form.onreset = () => { status.textContent = '検索条件をリセットしました。'; };
    return form;
  },
  play: interaction(async ({ canvas, userEvent }) => {
    const input = canvas.getByRole('textbox', { name: '検索' });
    const severity = canvas.getByRole('combobox', { name: '重要度' });
    await userEvent.type(input, 'quartz');
    await userEvent.tab();
    await expect(severity).toHaveFocus();
    await userEvent.selectOptions(severity, '高');
    await userEvent.tab();
    await expect(canvas.getByRole('button', { name: '検索する' })).toHaveFocus();
    await userEvent.keyboard('{Enter}');
    await expect(canvas.getByRole('status')).toHaveTextContent('検索語「quartz」／ 重要度「高」');
    await userEvent.tab();
    await userEvent.keyboard('{Enter}');
    await expect(input).toHaveValue('');
    await expect(severity).toHaveValue('すべて');
    await userEvent.tab({ shift: true });
  }),
};
