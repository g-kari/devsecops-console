import { expect } from 'storybook/test';

export default { id: 'findings', title: '画面例/対応一覧' };

// Synthetic display records only. The Go handler determines the actual next steps.
const rows = [
  {
    id: 'A01', asset: 'demo/checkout', environment: '本番', severity: 'high', status: 'active',
    task: '配備版と修正版を照合', reason: '検出元に修正版の記録があります。配備状況は未確認です。',
    title: '決済 API の依存関係', version: 'quartz @ 3.2.1 → 3.2.4', cve: 'CVE-2099-0001',
  },
  {
    id: 'A02', asset: 'demo/worker', environment: '検証', severity: 'high', status: 'resolved',
    task: '解消の根拠を確認', reason: '検出元では解決済みです。反映と再検査の記録を確認してください。',
    title: '受注処理の依存関係', version: 'quartz @ 3.2.1 → 3.2.4', cve: 'CVE-2099-0001',
  },
  {
    id: 'A03', asset: 'demo/checkout', environment: '本番', severity: 'medium', status: 'active',
    task: '利用中の版を確認', reason: '修正版の記録がなく、配備状況は未確認です。',
    title: '帳票出力の依存関係', version: 'print-sample @ 1.0.0', cve: '',
  },
];
const views = { list: '一覧（最終検出順）', action: '作業別', asset: '資産別', environment: '環境別', cve: 'CVE別', focus: '1件ずつ' };

function entry(row) {
  return `<li><article class="finding-item">
    <div class="finding-item-main">
      <p class="finding-next"><strong>${row.task}</strong><span>${row.reason}</span></p>
      <div class="finding-inline"><span class="badge badge-${row.severity}">${row.severity}</span>
        <span class="finding-caption">vulnerability</span><span class="finding-caption">${row.cve}</span></div>
      <h3>${row.title}</h3>
      <p class="finding-caption">${row.version}</p>
      <p class="finding-target">資産 ${row.asset} ／ 環境 ${row.environment}</p>
      <details class="finding-origin">
        <summary>出典と記録番号（サンプル）</summary>
        <p class="finding-caption">Asset ID: ${row.asset}</p>
        <p class="finding-caption">Finding ID: ${row.id}</p>
      </details>
    </div>
    <dl class="finding-row-states">
      <div><dt>検出元の状態</dt><dd>${row.status}</dd></div>
      <div><dt>ローカルトリアージ</dt><dd>未確認</dd></div>
      <div><dt>EPSS</dt><dd>不明</dd></div>
      <div><dt>KEV</dt><dd>不明</dd></div>
    </dl>
  </article></li>`;
}

function results(view, index = 0) {
  const group = {
    asset: row => '資産 ' + row.asset,
    environment: row => '環境 ' + row.environment,
    cve: row => row.cve || 'CVE の指定なし',
    action: row => row.task,
  }[view];
  const groups = group ? Object.groupBy(rows, group) : { '': view === 'focus' ? [rows[index]] : rows };
  const heading = view === 'list' ? '次に確認すること' : view === 'focus' ? '1件ずつ確認' : views[view];
  return `
    <div class="section-heading"><h2>${heading}</h2>
      <p class="text-muted">${view === 'focus' ? index + 1 : '1–3'} / 3 件</p></div>
    ${group ? '<p class="finding-section-note">このページの記録だけを分類しています。</p>' : ''}
    ${Object.entries(groups).map(([name, items]) => `
      ${name ? `<div class="finding-group-heading"><strong>${name}</strong><span>${items.length} 件</span></div>` : ''}
      <ul class="finding-list">${items.map(entry).join('')}</ul>`).join('')}`;
}

export const Queue = {
  name: '観点の切り替え',
  args: { view: 'list' },
  argTypes: {
    view: { name: '観点', options: Object.keys(views), control: { type: 'select', labels: views } },
  },
  render: ({ view }) => {
    const root = document.createElement('div');
    root.innerHTML = `
      <header class="finding-page-heading finding-work-heading">
        <h1>対応一覧</h1>
        <form class="finding-view-switch">
          <label for="finding-view">観点</label>
          <select id="finding-view">${Object.entries(views).map(([key, label]) =>
            `<option value="${key}">${label}</option>`).join('')}</select>
          <button class="btn btn-ghost interactive-scale" type="submit">切り替え</button>
        </form>
      </header>
      <div class="finding-work-summary"><span>架空データ 3 件</span><span>Active 2</span><span>Resolved 1</span></div>
      <section class="finding-results" aria-live="polite"></section>
      <nav class="pagination" aria-label="1件ずつ確認">
        <button type="button" class="btn btn-ghost interactive-scale">前の1件</button>
        <button type="button" class="btn btn-ghost interactive-scale">次の1件</button>
      </nav>`;
    const select = root.querySelector('select');
    const [prev, next] = root.querySelectorAll('nav button');
    select.value = Object.hasOwn(views, view) ? view : 'list';
    function show(mode, index) {
      root.querySelector('.finding-results').innerHTML = results(mode, index);
      root.querySelector('nav').hidden = mode !== 'focus';
      root.querySelector('nav').classList.toggle('pagination', mode === 'focus');
      prev.disabled = index === 0;
      next.disabled = index === rows.length - 1;
      prev.onclick = () => show(mode, index - 1);
      next.onclick = () => show(mode, index + 1);
    }
    root.querySelector('form').onsubmit = event => {
      event.preventDefault();
      show(select.value, 0);
    };
    show(select.value, 0);
    return root;
  },
  play: async ({ canvas, userEvent }) => {
    const view = canvas.getByRole('combobox', { name: '観点' });
    const change = canvas.getByRole('button', { name: '切り替え' });
    const initial = view.value;
    await userEvent.selectOptions(view, 'cve');
    await userEvent.click(change);
    await expect(canvas.getByText('CVE の指定なし')).toBeVisible();
    await expect(canvas.getAllByRole('article')).toHaveLength(3);
    await userEvent.selectOptions(view, 'focus');
    await userEvent.click(change);
    await userEvent.click(canvas.getByRole('button', { name: '次の1件' }));
    await expect(canvas.getAllByRole('article')).toHaveLength(1);
    await expect(canvas.getByText('解消の根拠を確認')).toBeVisible();
    await userEvent.selectOptions(view, initial);
    await userEvent.click(change);
  },
};

export const Empty = {
  name: '検索結果がない場合',
  render: () => `
    <h1>対応一覧</h1>
    <section class="finding-empty"><h2>一致する Finding がありません</h2>
      <p>検索条件を減らすか、先頭ページから確認してください。未収集のデータは表示されません。</p></section>`,
};

export const Unavailable = {
  name: '取得に失敗した場合',
  render: () => `
    <section class="card finding-empty"><span class="badge badge-error">取得失敗</span>
      <h1>対応一覧を読み込めませんでした</h1>
      <p>現在の件数は不明です。時間をおいて再度確認してください。</p></section>`,
};
