import { expect } from 'storybook/test';
import './foundations.css';

export default { id: 'foundations', title: '基礎/配色と文字' };

const colors = [
  ['bg', 'ページの背景'], ['surface', '表や入力欄の背景'], ['border', '区切り線'],
  ['text', '本文'], ['muted', '補足・単位'], ['control', '入力欄の輪郭'],
  ['accent', '主要な操作'], ['link', 'リンク'], ['focus', 'キーボードフォーカス'],
  ['warning', '要確認'], ['danger', '重大・失敗'],
];

export const Palette = {
  name: '色の役割',
  render: () => `
    <h1>色の役割</h1>
    <p>表示モードを切り替えると、同じ用途の色がどう変わるかを確認できます。</p>
    <ul class="ds-specimens">${colors.map(([token, usage]) => `
      <li><i class="ds-${token}" aria-hidden="true"></i>
        <span>${usage}<code>--color-${token}</code></span></li>`).join('')}
    </ul>
    <section class="card">
      <h2>状態を文字でも伝える</h2>
      <p class="finding-inline"><span class="badge badge-error">取得失敗</span>最終更新は 09:30 です。現在の件数は不明です。</p>
      <p class="finding-inline"><span class="badge badge-warn">一部取得</span>3 件中 2 件を取得しました。残り 1 件の結果を確認してください。</p>
    </section>`,
};

const corners = [
  ['--radius-sm', '入力欄'], ['--radius', '標準'],
  ['--md-sys-shape-corner-large', 'カード'], ['--md-sys-shape-corner-full', '主要ボタン'],
];

function dimension(token) {
  const value = getComputedStyle(document.documentElement).getPropertyValue(token).trim();
  if (!/^\d+(?:\.\d+)?(?:px|rem)$/.test(value)) throw new Error('寸法を確認してください ' + token);
  return value;
}

export const Typography = {
  name: '文字と余白',
  render: () => `
    <header class="finding-page-heading"><h1>対応一覧</h1></header>
    <section class="card">
      <h2>決済 API の更新</h2>
      <p>配備したバージョンと修正版を照合してください。</p>
      <p class="field-hint">現在の配備状況は未確認です。</p>
      <span class="finding-caption">demo/checkout · quartz 3.2.1 → 3.2.4</span>
    </section>
    <section class="card">
      <h2>余白</h2>
      <dl class="ds-space">${[1, 2, 3, 4, 6, 8].map(step => `
        <dt><code>--space-${step}</code></dt>
        <dd><i aria-hidden="true" style="width: var(--space-${step})"></i>${dimension('--space-' + step)}</dd>`).join('')}
      </dl>
    </section>
    <section class="card">
      <h2>角丸</h2>
      <p>同じ大きさで角の形を比較できます。両端を丸める指定は高さの半分までが見た目に反映されます。</p>
      <ul class="ds-corners">${corners.map(([token, usage]) => `
        <li><i aria-hidden="true" style="border-radius: var(${token})"></i>
          <span>${usage} · ${dimension(token)}<code>${token}</code></span></li>`).join('')}
      </ul>
    </section>`,
  play: async ({ canvasElement }) => {
    const root = getComputedStyle(document.documentElement);
    const bars = canvasElement.querySelectorAll('.ds-space i');
    await expect(bars).toHaveLength(6);
    for (const bar of bars) {
      const label = bar.parentElement.textContent.trim();
      const width = parseFloat(label) * (label.endsWith('rem') ? parseFloat(root.fontSize) : 1);
      await expect(Math.abs(bar.getBoundingClientRect().width - width)).toBeLessThan(0.1);
    }
    const shapes = canvasElement.querySelectorAll('.ds-corners i');
    await expect(shapes).toHaveLength(4);
    for (const shape of shapes) {
      const token = shape.parentElement.querySelector('code').textContent;
      await expect(getComputedStyle(shape).borderTopLeftRadius).toBe(dimension(token));
    }
  },
};
