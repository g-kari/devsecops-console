import { interaction } from './interaction.js';
import { expect } from 'storybook/test';

export default { id: 'findings', title: '画面例/対応一覧' };

// These fixtures, including the evidence and the next steps, are fictional.
const rows = [
  {
    id: 'A01', asset: 'demo/checkout', environment: '本番', severity: 'high', status: 'active',
    task: '配備版と修正版を照合', reason: '検出元に修正版の記録があります。配備状況は未確認です。',
    title: '決済 API の依存関係', version: 'quartz 3.2.1 → 3.2.4', cve: 'CVE-2099-0001',
    source: 'dependabot', alertNumber: 41, observed: '10:42', epss: '3.2%（最新）',
  },
  {
    id: 'A02', asset: 'demo/worker', environment: '検証', severity: 'high', status: 'resolved',
    task: '解消の根拠を確認', reason: '検出元では解決済みです。反映と再検査の記録を確認してください。',
    title: '受注処理の依存関係', version: 'quartz 3.2.1 → 3.2.4', cve: 'CVE-2099-0001',
    source: 'trivy', assetType: 'container_image', observed: '10:16', epss: '3.2%（最新）',
  },
  {
    id: 'A03', asset: 'demo/checkout', environment: '本番', severity: 'medium', status: 'active',
    task: '利用中の版を確認', reason: '修正版の記録がなく、配備状況は未確認です。',
    title: '帳票出力の依存関係', version: 'print-sample 1.0.0', cve: '',
    source: 'trivy', assetType: 'filesystem', observed: '09:34',
  },
  {
    id: 'A04', asset: 'demo/catalog', environment: '開発', severity: 'low', status: 'suppressed',
    task: '抑制の理由を確認', reason: '検出元で抑制中です。対象と理由を確認してください。',
    title: '商品データの変換処理', version: 'sample-csv 1.4.1', cve: 'CVE-2099-0002',
    source: 'dependabot', alertNumber: 42, observed: '09:05',
  },
];
const views = { list: '最終検出順', action: '作業別', asset: '資産別', environment: '環境別', cve: 'CVE別', focus: '1件ずつ' };
const statuses = { active: '検出中', resolved: '検出元で解決', suppressed: '抑制中', unknown: '不明' };
const severity = { critical: '重大', high: '高', medium: '中', low: '低', unknown: '不明' };
const groups = {
  asset: row => row.asset,
  environment: row => '環境 ' + row.environment,
  cve: row => row.cve || 'CVE の指定なし',
  action: row => row.task,
};

function evidence(row) {
  return `<dl class="finding-row-states">
    <div><dt>検出元の状態</dt><dd>${row.source} · ${row.status}</dd></div>
    <div><dt>ローカルトリアージ</dt><dd>未確認</dd></div>
    <div><dt>EPSS</dt><dd>${row.epss || '不明（証拠なし）'}</dd></div>
    <div><dt>KEV</dt><dd>不明（証拠なし）</dd></div>
    <div><dt>分類・深刻度</dt><dd>vulnerability · ${row.severity}</dd></div>
    <div><dt>最終検出 (UTC)</dt><dd>2099-05-10 ${row.observed}</dd></div>
    <div><dt>検出元の ID</dt><dd>${row.source}-${row.id}</dd></div>
    <div><dt>Asset ID</dt><dd>${row.asset}</dd></div>
    <div><dt>Finding ID</dt><dd>${row.id}</dd></div>
  </dl>`;
}

function identityContext(row) {
  return row.source === 'trivy' && row.assetType ? `<span class="assistive">　種別 ${row.assetType}</span>` : '';
}

function entry(row, mode) {
  const alert = (mode === 'list' || mode === 'cve') && row.source === 'dependabot' && row.alertNumber
    ? `<span class="assistive">　アラート ${row.alertNumber}</span>` : '';
  const assetType = row.source === 'trivy' && row.assetType ? `<span class="assistive">　種別 ${row.assetType}</span>` : '';
  const [name, version, , fixed] = row.version.split(' ');
  const reason = row.status === 'active' ? (fixed ? '配備状況は未確認' : '修正版の記録なし。配備状況は未確認') : row.reason;
  return `<li><article class="finding-item">
    <div class="finding-identity">
      <a class="finding-asset-link" data-asset="${row.asset}" href="#findings-heading">${row.asset}${identityContext(row)}</a>
      ${environmentLinks(row, name, alert)}
    </div>
    <div class="finding-item-main">
      <h3><a id="record-${row.id}" data-record="${row.id}" href="#heading-decision">
        <span class="finding-labels">
          <span class="finding-subject">
            ${row.source === 'trivy' && row.assetType ? `<span class="finding-reference" aria-hidden="true">trivy · ${row.assetType}</span>` : ''}
            <strong>${name}</strong>
            ${version ? '<span>検出時の版 ' + version + '</span>' : ''}
            ${fixed ? '<span>修正版 ' + fixed + '</span>' : ''}
            ${row.cve ? '<span class="finding-reference">' + row.cve + '</span>' : ''}
          </span>
          <span class="finding-guidance"><span class="finding-task">${row.task}</span> <span class="finding-why">${reason}</span></span>
        </span>
        ${alert}<span class="assistive">　資産 ${row.asset}　検出元 ${row.source}</span>${assetType}
      </a></h3>
    </div>
    <div class="finding-status">
      <span class="badge badge-${row.severity}"><span class="assistive">深刻度 </span>${severity[row.severity]}</span>
      <span>${statuses[row.status]}</span>
    </div>
    <details class="finding-origin">
      <summary><span class="finding-record-label">指標と記録</span><span class="finding-record-title">${row.source} · 2099-05-10 ${row.observed} UTC</span>${alert ? `<span class="assistive">　${row.asset} アラート ${row.alertNumber}</span>` : assetType}</summary>
      <div class="finding-source-note"><p>${row.title}</p><p>${row.reason}</p></div>
      ${evidence(row)}
    </details>
  </article></li>`;
}

const options = labels => Object.entries(labels).map(([key, label]) =>
  `<option value="${key}">${label}</option>`).join('');

function controls() {
  return `<header class="finding-page-heading finding-work-heading">
    <h1>対応一覧 <span class="finding-count" role="status"></span></h1>
    <form class="finding-view-switch">
      <label for="finding-view">観点</label>
      <select id="finding-view" name="view">${options(views)}</select>
      <button class="btn btn-ghost interactive-scale" type="submit">切り替え</button>
    </form>
  </header>
  <form class="finding-work-filters" role="search" aria-label="Findings を絞り込む">
    <div class="finding-query-line">
      <label for="finding-q" class="assistive">検索</label>
      <input id="finding-q" name="q" type="text" maxlength="256" placeholder="資産名・CVE など" aria-describedby="finding-search-hint">
      <button class="btn btn-primary interactive-scale" type="submit">検索</button>
    </div>
    <details class="finding-more-filters">
      <summary>絞り込み</summary>
      <p class="field-hint" id="finding-search-hint">タイトル、パッケージ、検出元の ID も検索できます。部分一致で、% と _ も文字として扱います。</p>
      <div class="finding-filter-grid">
        <div class="field">
          <label for="finding-source">検出元</label>
          <input id="finding-source" name="source" type="text" maxlength="64" list="finding-sources" placeholder="すべて">
          <datalist id="finding-sources">
            <option value="dependabot"><option value="trivy">
            <option value="github_code_scanning"><option value="github_secret_scanning">
          </datalist>
        </div>
        <div class="field">
          <label for="finding-severity">深刻度</label>
          <select id="finding-severity" name="severity"><option value="">すべて</option>
            ${options({ critical: 'critical', high: 'high', medium: 'medium', low: 'low', unknown: '不明' })}
          </select>
        </div>
        <div class="field">
          <label for="finding-source-status">検出元の状態</label>
          <select id="finding-source-status" name="source_status">
            <option value="">すべて（解決済みを含む）</option>${options(statuses)}
          </select>
        </div>
        <div class="field">
          <label for="finding-asset">Asset ID</label>
          <input id="finding-asset" name="asset_id" type="text" maxlength="128" placeholder="完全一致">
        </div>
        <div class="field">
          <label for="finding-cve">CVE</label>
          <input id="finding-cve" name="cve" type="text" maxlength="28" placeholder="CVE-2099-0001">
        </div>
        <div class="field">
          <label for="finding-limit">1 ページの件数</label>
          <input id="finding-limit" name="limit" type="number" min="1" max="200" value="50" required aria-describedby="finding-limit-hint">
          <p class="field-hint" id="finding-limit-hint">最大200件。「1件ずつ」でのみ1件に固定します。</p>
        </div>
      </div>
      <div class="finding-filter-actions">
        <button class="btn btn-primary interactive-scale" type="submit">条件を適用</button>
        <a data-reset href="#finding-q">条件をリセット</a>
      </div>
    </details>
  </form>
  <section class="finding-results" aria-labelledby="findings-heading"></section>`;
}

function matches(row, filter) {
  const searchable = [row.asset, row.title, row.cve, row.version, row.source + '-' + row.id];
  return searchable.some(text => text.toLowerCase().includes(filter.q.toLowerCase())) &&
    (!filter.asset_id || row.asset === filter.asset_id) &&
    (!filter.cve || row.cve === filter.cve.toUpperCase()) &&
    (!filter.severity || row.severity === filter.severity) &&
    (!filter.source || row.source === filter.source.toLowerCase()) &&
    (!filter.source_status || row.status === filter.source_status);
}

const empty = '一致する Finding がありません';
const retry = '検索条件を減らすか、先頭ページから確認してください。未収集のデータは表示されません。';

const previewTitles = { actions: '修正候補', saved: '保存検索' };

function results(mode, filtered, start, limit, status) {
  const items = filtered.slice(start, start + limit);
  const group = groups[mode];
  const sections = group ? Object.groupBy(items, group) : { '': items };
  const heading = mode === 'list' ? '次に確認すること' : mode === 'focus' ? '1件ずつ確認' : views[mode];
  const range = (items.length > 1 ? `${start + 1}–` : '') + (start + items.length) + ' / ' + filtered.length + ' 件';
  const sources = Object.entries(Object.groupBy(items, row => row.source));
  const count = status => items.filter(row => row.status === status).length;
  return `<div class="section-heading finding-list-header">
      <h2 id="findings-heading" tabindex="-1">${heading}</h2>
      <div class="page-actions">
        <a id="queue-actions" data-preview="actions">${previewTitles.actions}</a>
        <a id="queue-saved" href="#/findings/saved" data-preview="saved">${previewTitles.saved}</a>
        <a data-status>${status ? '全状態を表示' : '検出中のみ'}</a>
      </div>
    </div>
    ${group && items.length ? '<p class="finding-section-note">このページの記録を分類しています。</p>' : ''}
    ${!items.length ? `<div class="finding-empty"><h3>${empty}</h3><p>${retry}</p><a class="btn btn-ghost" data-reset href="#finding-q">すべての Findings を見る</a></div>` :
      Object.entries(sections).map(([name, records]) => `
        ${name ? `<div class="finding-group-heading"><strong>${name}</strong><span>${records.length} 件</span></div>` : ''}
        <ul class="finding-list">${records.map(row => entry(row, mode)).join('')}</ul>`).join('')}
    <nav class="pagination" aria-label="Findings のページ">
      ${start ? `<button type="button" class="btn btn-ghost interactive-scale" data-step="-1">${mode === 'focus' ? '前の1件' : '前へ'}</button>` : ''}
      <span class="pagination-info">${range}</span>
      ${start + limit < filtered.length ? `<button type="button" class="btn btn-ghost interactive-scale" data-step="1">${mode === 'focus' ? '次の1件' : '次へ'}</button>` : ''}
    </nav>
    <div class="finding-work-summary">
      <span>このページの Active（検出中） <strong>${count('active')}</strong>件</span>
      <span>このページの Resolved（解決済み） <strong>${count('resolved')}</strong>件</span>
    </div>
    <details class="finding-source-mix"><summary>表示中の検出元（${sources.length}種類）</summary>
      <ul>${sources.map(([source, records]) => `<li><span>${source}</span>
        <meter min="0" max="${items.length}" value="${records.length}" aria-label="${source} 表示中 ${records.length} 件"></meter>
        <strong>${records.length}</strong></li>`).join('')}</ul>
    </details>
    <p class="finding-section-note">架空の記録です。検索や表示の操作はこの画面内で完結します。</p>`;
}

const facts = {
  deployment: '配備記録',
  summary: 'AI要約・和訳',
  audit: '監査結果',
  events: '対応履歴',
  linear: 'Linear の課題',
};

function factBody(row, key) {
  if (key === 'linear') {
    if (row.id !== 'A01') return '<p>関連付けた Issue はありません。</p>';
    return `<p>最後に確認した状態です。Linear で完了しても、この案件の解消にはなりません。</p>
      <h3>APP</h3><p>APP-42（架空の Issue）</p>
      <dl class="fc-facts"><div><dt>状態</dt><dd>対応中</dd></div>
      <div><dt>確認日時（UTC）</dt><dd>2099-05-10 10:42</dd></div></dl>
      <h3>OPS</h3><p class="finding-notice">起票結果が未確認です。再送せず、保存済みの Issue ID で照合してください。</p>`;
  }
  if (key === 'summary') return '<p>未提供。原文は検出元の記録で確認してください。</p>';
  if (key === 'audit') return '<p>未確認。この資産の配備版と照合した監査結果はありません。</p>';
  if (key === 'events') {
    const events = [
      { time: `2099-05-10T${row.observed}:00Z`, type: '検出元の状態を記録', after: statuses[row.status], id: `demo-${row.id}-02` },
      { time: '2099-05-10T08:00:00Z', type: '検出を登録', after: `${row.asset}/${row.id}`, id: `demo-${row.id}-01` },
    ];
    return `<ol class="investigation-timeline" aria-label="対応履歴">
      ${events.map(({ time, type, after, id }, index) => `
        <li><span class="text-muted">${time}</span><strong>${type}</strong>
          <dl><div><dt>記録者</dt><dd>${row.source}</dd></div>
          <div><dt>変更前</dt><dd>記録なし</dd></div>
          <div><dt>変更後</dt><dd>${after}</dd></div></dl>
          <details><summary aria-label="イベントIDを確認（${type}、${time}、${index + 1}件目）">イベントIDを確認</summary><code>${id}</code></details></li>`).join('')}
    </ol>`;
  }
  return `<dl class="fc-facts">
    <div><dt>検出元の記録</dt><dd>${row.version}</dd></div>
    <div><dt>最終検出</dt><dd>2099-05-10 ${row.observed} UTC</dd></div>
    <div><dt>配備版</dt><dd>未確認</dd></div>
  </dl><p>検出元の版から、実際の配備状況は判断できません。</p>`;
}

const deploymentFields = `
  <div class="field deployment-name">
    <label for="demo-env">環境名（必須）</label>
    <input id="demo-env" name="env" type="text" required maxlength="64" aria-describedby="demo-env-error" placeholder="例　本番、検証、開発">
    <span id="demo-env-error" role="alert"></span>
  </div>
  <div class="field"><label for="demo-version">配備版（任意）</label><input id="demo-version" name="version" type="text" maxlength="128" placeholder="未確認"></div>
  <div class="field"><label for="demo-exposure">公開範囲（任意）</label><select id="demo-exposure" name="exposure"><option>未確認</option><option>インターネット公開</option><option>内部のみ</option><option>非公開</option></select></div>
  <button class="btn btn-primary" type="submit">保存して戻る</button>`;

function environmentLinks(row, name, alert) {
  if (!row.editable) return `<span class="finding-env">${row.environment}</span>`;
  const label = row.manual ? '編集・追加' : row.environment ? '配備情報を入力' : '<span aria-hidden="true">＋ </span>環境を入力';
  const manual = document.createElement('span');
  manual.className = 'deployment-manual';
  if (row.manual) manual.textContent = [row.manual.env, row.manual.version].filter(Boolean).join(' · ') + '（手入力）';
  return `<div class="finding-env">
    ${row.environment ? '<span>' + row.environment + '</span>' : ''}${row.manual ? manual.outerHTML : ''}
    <a class="deployment-edit" id="deployment-${row.id}" data-deployment="${row.id}" href="#heading-deployment"><span class="deployment-label">${label}</span><span class="assistive">　${row.asset} ${name} ${row.cve}</span>${alert}${identityContext(row)}</a>
  </div>`;
}

function queue({ view, expanded = false, records = rows } = {}) {
  const root = document.createElement('div');
  const list = document.createElement('div');
  root.className = 'fc-board';
  list.className = 'fc-pane fc-queue';
  root.append(list);
  list.innerHTML = controls();
  const select = list.querySelector('#finding-view');
  const form = list.querySelector('.finding-work-filters');
  const more = form.querySelector('details');
  const readFilter = () => Object.fromEntries(new FormData(form));
  let filter = readFilter();
  let mode = Object.hasOwn(views, view) ? view : 'list';
  let start = 0;
  const limit = () => mode === 'focus' ? 1 : Number(filter.limit);

  // Keep ancestor nodes mounted, including the query, scroll position and open disclosures.
  function trimAfter(pane) {
    while (root.lastElementChild !== pane) root.lastElementChild.remove();
    pane.querySelector('[aria-current]')?.removeAttribute('aria-current');
    root.dataset.depth = root.childElementCount;
  }

  function openPane(opener, kind, title, backLabel, content, tools = '') {
    const parent = opener.closest('.fc-pane');
    trimAfter(parent);
    opener.setAttribute('aria-current', 'true');
    const pane = document.createElement('section');
    pane.className = 'fc-pane fc-' + kind;
    pane.setAttribute('aria-labelledby', 'heading-' + kind);
    pane.innerHTML = `<div class="fc-tools">
      <a href="#${opener.id}">${backLabel}</a>${tools}
    </div><p class="fc-meta"></p><h2 id="heading-${kind}" tabindex="-1">${title}</h2>${content}`;
    pane.querySelector('.fc-tools a').onclick = event => {
      event.preventDefault();
      trimAfter(parent);
      opener.focus();
    };
    root.append(pane);
    root.dataset.depth = root.childElementCount;
    if (root.isConnected) pane.querySelector('h2').focus();
    return pane;
  }

  function openDeployment(link) {
    const row = records.find(item => item.id === link.dataset.deployment);
    let caption = '';
    if (row.source === 'trivy' && row.assetType) {
      caption = ` <span class="finding-caption">種別 ${row.assetType}</span>`;
    } else if (row.source === 'dependabot' && row.alertNumber) {
      caption = ` <span class="finding-caption">アラート ${row.alertNumber}</span>`;
    }
    const pane = openPane(link, 'deployment', '環境と配備情報' + caption, '対応一覧へ戻る',
      `<form class="deployment-fields">${deploymentFields}</form>`);
    pane.querySelector('.fc-meta').textContent = [row.asset, row.source].join(' · ');
    const editor = pane.querySelector('form');
    for (const [key, value] of Object.entries(row.manual || {})) editor.elements[key].value = value;
    editor.elements.env.pattern = '.*\\S.*';
    editor.onsubmit = event => {
      event.preventDefault();
      row.manual = Object.fromEntries(new FormData(editor));
      row.manual.env = row.manual.env.trim();
      row.manual.version = row.manual.version.trim();
      show(start);
      list.querySelector('#' + link.id).focus();
    };
  }

  function openDecision(link) {
    const row = records.find(item => item.id === link.dataset.record);
    const links = [...list.querySelectorAll('[data-record]')];
    const index = links.indexOf(link);
    const tools = `<span>
      <button class="btn btn-ghost" type="button" data-move="-1" ${index === 0 ? 'disabled' : ''}>前の案件</button>
      ${index + 1} / ${links.length}
      <button class="btn btn-ghost" type="button" data-move="1" ${index === links.length - 1 ? 'disabled' : ''}>次の案件</button>
    </span>`;
    const meta = row.environment + ' / ' + row.asset;
    const factLink = key => `<a class="fc-link" id="open-${key}" data-fact="${key}" href="#heading-fact">${facts[key]}</a>`;
    const decision = openPane(link, 'decision', row.title, '対応一覧へ戻る', `
      <h3>次にすること</h3><p><strong>${row.task}</strong></p><p>${row.reason}</p>
      <nav class="investigation-rail" aria-label="調査の切り替え">
        ${factLink('deployment')}${factLink('summary')}${factLink('events')}
      </nav>
      <h3>判断の根拠</h3>
      <dl class="fc-facts">
        <div><dt>検出元の記録</dt><dd>${row.version}</dd></div>
        <div><dt>未確認</dt><dd>実際の配備版</dd></div>
      </dl>
      ${factLink('audit')}${factLink('linear')}`, tools);
    const count = document.createElement('span');
    count.textContent = '2件';
    decision.querySelector('#open-events').append(count);
    decision.querySelector('.fc-meta').textContent = meta;
    for (const button of decision.querySelectorAll('[data-move]')) {
      button.onclick = () => openDecision(links[index + Number(button.dataset.move)]);
    }
    for (const action of decision.querySelectorAll('[data-fact]')) {
      action.onclick = event => {
        event.preventDefault();
        const key = action.dataset.fact;
        const fact = openPane(action, 'fact', facts[key], '対応判断へ戻る',
          factBody(row, key) + (key === 'deployment'
            ? '<a class="fc-link" id="open-origin" href="#heading-origin">元の記録</a>' : ''));
        fact.querySelector('.fc-meta').textContent = meta;
        const origin = fact.querySelector('#open-origin');
        if (!origin) return;
        origin.onclick = next => {
          next.preventDefault();
          const record = openPane(origin, 'origin', '元の記録', facts[key] + 'へ戻る', evidence(row));
          record.querySelector('.fc-meta').textContent = meta;
        };
      };
    }
  }

  function show(offset = 0) {
    trimAfter(list);
    start = offset;
    select.value = mode;
    const filtered = records.filter(row => matches(row, filter));
    list.querySelector('.finding-count').textContent = filtered.length + '件';
    list.querySelector('.finding-results').innerHTML = results(mode, filtered, start, limit(), filter.source_status);
    // Mirror the queue routes as fragments so the preview never requests a console page.
    const query = new URLSearchParams(Object.entries(filter).filter(([, value]) => value));
    if (mode !== 'list') query.set('view', mode);
    query.set('offset', '0');
    const actions = new URLSearchParams(query);
    if (start) actions.set('queue_offset', start);
    actions.sort();
    list.querySelector('#queue-actions').href = '#/findings/actions?' + actions;
    if (filter.source_status) query.delete('source_status');
    else query.set('source_status', 'active');
    query.sort();
    list.querySelector('[data-status]').href = '#/findings?' + query;
    more.open = false;
    const labels = { q: '検索', source: '検出元', severity: '深刻度', source_status: '状態', asset_id: '資産', cve: 'CVE' };
    const keys = Object.keys(labels).filter(key => filter[key]);
    more.querySelector('summary').textContent = keys.some(key => key !== 'q') ? '絞り込み中' : '絞り込み';
    form.querySelector('.finding-applied')?.remove();
    if (!keys.length) return;
    const applied = document.createElement('div');
    applied.className = 'finding-applied';
    applied.innerHTML = '<a data-reset href="#finding-q">すべて解除</a>';
    for (const key of keys) {
      const text = document.createElement('span');
      text.textContent = key === 'q' ? '検索「' + filter.q + '」' : labels[key] + ' ' + (key === 'source_status' ? statuses[filter[key]] : filter[key]);
      applied.lastElementChild.before(text);
    }
    form.append(applied);
  }

  list.querySelector('.finding-view-switch').onsubmit = event => {
    event.preventDefault();
    mode = select.value;
    show();
  };
  form.onsubmit = event => {
    event.preventDefault();
    filter = readFilter();
    show();
    list.querySelector('h2').focus();
  };
  list.onclick = event => {
    const target = event.target.closest('a, button');
    if (!target) return;
    const { step, record, asset, reset } = target.dataset;
    if (Object.hasOwn(previewTitles, target.dataset.preview)) {
      event.preventDefault();
      const pane = openPane(target, 'destination', previewTitles[target.dataset.preview], '対応一覧へ戻る',
        '<p>この見本ではリンク先だけを確認できます。</p>');
      pane.querySelector('.fc-meta').textContent = target.hash.slice(1);
      if (target.dataset.preview === 'actions') {
        const guide = document.createElement('p');
        guide.textContent = '実画面では「詳細」を Enter で開き、ブラウザーで戻ると、元の「詳細」が見えていればそこから操作を続けられます。Tab で「観測の根拠」、Shift+Tab で「出典と根拠」に移ります。';
        pane.append(guide);
      }
    } else if (target.hasAttribute('data-status')) {
      event.preventDefault();
      filter.source_status = filter.source_status ? '' : 'active';
      form.elements.source_status.value = filter.source_status;
      show();
      list.querySelector('[data-status]').focus();
    } else if (step) {
      show(start + Number(step) * limit());
      list.querySelector('h2').focus();
    } else if (reset !== undefined || asset) {
      event.preventDefault();
      form.reset();
      if (asset) form.elements.asset_id.value = asset;
      filter = readFilter();
      show();
      list.querySelector(asset ? 'h2' : '#finding-q').focus();
    } else if (target.dataset.deployment) {
      event.preventDefault();
      openDeployment(target);
    } else if (record) {
      event.preventDefault();
      openDecision(target);
    }
  };
  show();
  if (expanded) {
    openDecision(list.querySelector('[data-record]'));
    root.querySelector('#open-deployment').click();
  }
  return root;
}

export const Queue = {
  name: '観点の切り替え',
  args: { view: 'list' },
  argTypes: { view: { name: '観点', options: Object.keys(views), control: { type: 'select', labels: views } } },
  render: queue,
  play: interaction(async ({ canvas, canvasElement, userEvent }) => {
    const view = canvas.getByRole('combobox', { name: '観点' });
    const change = canvas.getByRole('button', { name: '切り替え' });
    const initial = view.value;
    const checkLinks = async (query, status, offset = '') => {
      const links = canvasElement.querySelectorAll('.finding-list-header a');
      await expect(links).toHaveLength(3);
      await expect(links[0]).toHaveAccessibleName('修正候補');
      await expect(links[0]).toHaveAttribute('href', '#/findings/actions?limit=50&offset=0' + offset + query);
      await expect(links[1]).toHaveAccessibleName('保存検索');
      await expect(links[1]).toHaveAttribute('href', '#/findings/saved');
      await expect(links[2]).toHaveAccessibleName(status ? '全状態を表示' : '検出中のみ');
      await expect(links[2]).toHaveAttribute('href', '#/findings?limit=50&offset=0' +
        (status ? query.replace('&source_status=active', '') : '&source_status=active' + query));
    };
    const viewQuery = initial === 'list' ? '' : '&view=' + initial;
    await checkLinks(viewQuery, false);
    await userEvent.click(canvas.getByRole('link', { name: '検出中のみ' }));
    await expect(canvas.getByText('2件')).toBeVisible();
    await checkLinks('&source_status=active' + viewQuery, true);
    await userEvent.click(canvas.getByRole('link', { name: '全状態を表示' }));
    await userEvent.selectOptions(view, 'cve');
    await userEvent.click(change);
    await expect(canvas.getByText('CVE の指定なし')).toBeVisible();
    await expect(canvas.getAllByRole('article')).toHaveLength(rows.length);
    for (const row of rows) {
      const name = row.asset + (row.source === 'trivy' ? ' 種別 ' + row.assetType : '');
      await expect(canvas.getByRole('link', { name })).toBeVisible();
    }
    const sameCVE = canvas.getAllByRole('link', { name: /CVE-2099-0001/ });
    await expect(sameCVE).toHaveLength(2);
    for (const record of sameCVE) {
      const row = rows.find(item => item.id === record.dataset.record);
      if (row.source === 'dependabot') {
        await expect(record).toHaveAccessibleName(new RegExp('アラート ' + row.alertNumber + '\\s+資産 '));
      }
      const suffix = row.source === 'trivy' ? '\\s+種別 ' + row.assetType : '';
      await expect(record).toHaveAccessibleName(new RegExp('資産 ' + row.asset + '\\s+検出元 ' + row.source + suffix + '$'));
    }
    for (const row of rows) {
      const summary = canvasElement.querySelector('#record-' + row.id).closest('article').querySelector('.finding-origin summary');
      const suffix = row.source === 'trivy' ? ' 種別 ' + row.assetType : ' ' + row.asset + ' アラート ' + row.alertNumber;
      await expect(summary).toHaveTextContent(row.source + ' · 2099-05-10 ' + row.observed + ' UTC' + suffix);
    }
    await userEvent.selectOptions(view, 'focus');
    await userEvent.click(change);
    await userEvent.click(canvas.getByRole('button', { name: '次の1件' }));
    await checkLinks('&view=focus', false, '&queue_offset=1');
    await expect(canvas.getAllByRole('article')).toHaveLength(1);
    await expect(canvas.getByText('解消の根拠を確認')).toBeVisible();
    await userEvent.click(canvas.getByText('絞り込み'));
    await userEvent.selectOptions(canvas.getByRole('combobox', { name: '深刻度' }), 'high');
    await userEvent.click(canvas.getByRole('button', { name: '条件を適用' }));
    await expect(canvas.getByText('2件')).toBeVisible();
    await userEvent.type(canvas.getByRole('textbox', { name: '検索' }), '決済{Enter}');
    await expect(canvas.getByText('1件')).toBeVisible();
    await userEvent.click(canvas.getByText('指標と記録'));
    await expect(canvas.getByText('dependabot-A01')).toBeVisible();
    const task = canvas.getByRole('link', { name: /配備版と修正版を照合/ });
    await expect(task).toHaveTextContent('quartz');
    await expect(task).toHaveTextContent('修正版 3.2.4');
    await expect(task).toHaveTextContent('CVE-2099-0001');
    await userEvent.click(task);
    await expect(canvas.getByRole('heading', { name: '決済 API の依存関係' })).toBeVisible();
    await userEvent.click(canvas.getByRole('link', { name: '対応一覧へ戻る' }));
    await expect(task).toHaveFocus();
    await expect(canvas.getByText('dependabot-A01')).toBeVisible();
    await userEvent.click(canvas.getByRole('link', { name: 'すべて解除' }));
    await userEvent.selectOptions(view, initial);
    await userEvent.click(change);
    change.blur();
    window.scrollTo({ top: 0, behavior: 'instant' });
  }),
};

export const Columns = {
  name: '対応判断と配備記録',
  render: () => queue({ view: 'list', expanded: true }),
  play: interaction(async ({ canvas, userEvent }) => {
    const link = name => canvas.getByRole('link', { name });
    const heading = name => canvas.getByRole('heading', { name });
    await expect(heading('配備記録')).toBeVisible();
    const origin = link('元の記録');
    origin.focus();
    await userEvent.keyboard('{Enter}');
    await expect(heading('元の記録')).toHaveFocus();
    await expect(canvas.getByText('dependabot-A01', { selector: '.fc-origin dd' })).toBeVisible();
    await userEvent.click(link('配備記録へ戻る'));
    await expect(origin).toHaveFocus();
    await userEvent.click(link('対応判断へ戻る'));
    await expect(link('配備記録')).toHaveFocus();
    await userEvent.click(link('Linear の課題'));
    await expect(canvas.getByText('APP-42（架空の Issue）')).toBeVisible();
    await expect(canvas.getByText(/起票結果が未確認/)).toBeVisible();
    await userEvent.click(link('対応判断へ戻る'));
    await expect(link('Linear の課題')).toHaveFocus();
    await userEvent.click(canvas.getByRole('button', { name: '次の案件' }));
    await expect(heading('受注処理の依存関係')).toBeVisible();
    const history = canvas.getByRole('link', { name: /対応履歴.*2件/ });
    history.focus();
    await userEvent.keyboard('{Enter}');
    await expect(heading('対応履歴')).toHaveFocus();
    await expect(canvas.getByRole('list', { name: '対応履歴' }).children).toHaveLength(2);
    const [ref, older] = canvas.getAllByText('イベントIDを確認');
    await expect(ref).toHaveAccessibleName('イベントIDを確認（検出元の状態を記録、2099-05-10T10:16:00Z、1件目）');
    await expect(older).toHaveAccessibleName('イベントIDを確認（検出を登録、2099-05-10T08:00:00Z、2件目）');
    await userEvent.click(ref);
    await expect(canvas.getByText('demo-A02-02')).toBeVisible();
    await expect(canvas.getByText('demo-A02-01')).not.toBeVisible();
    await userEvent.click(ref);
    await expect(ref).toHaveFocus();
    await expect(canvas.getByText('demo-A02-02')).not.toBeVisible();
    await userEvent.tab();
    await expect(older).toHaveFocus();
    await userEvent.click(older);
    await expect(older).toHaveFocus();
    await expect(canvas.getByText('demo-A02-01')).toBeVisible();
    await userEvent.click(link('対応判断へ戻る'));
    await expect(history).toHaveFocus();
    await userEvent.click(link('監査結果'));
    await expect(heading('監査結果')).toBeVisible();
    await expect(canvas.queryByRole('link', { name: '元の記録' })).toBeNull();
    await userEvent.click(link('対応判断へ戻る'));
    await userEvent.click(canvas.getByRole('button', { name: '前の案件' }));
    await userEvent.click(link('配備記録'));
    await expect(heading('配備記録')).toHaveFocus();
  }),
};

export const Empty = {
  name: '検索結果がない場合',
  render: () => `
    <h1>対応一覧</h1>
    <section class="finding-empty"><h2>${empty}</h2><p>${retry}</p></section>`,
};

export const Unavailable = {
  name: '取得に失敗した場合',
  render: () => `
    <section class="card finding-empty"><span class="badge badge-error">取得失敗</span>
      <h1>対応一覧を読み込めませんでした</h1>
      <p>現在の件数は不明です。時間をおいて再度確認してください。</p></section>`,
};

export const DeploymentEntry = {
  name: '環境が未入力のとき',
  render: () => {
    const el = document.createElement('div');
    el.className = 'deployment-editor';
    el.innerHTML = `
      <h1>demo/checkout</h1>
      <p>quartz ／ CVE-2099-0001</p>
      <p class="field-hint">実画面で同じ環境の保存が競合すると、案内に環境名が出ます。対象が残っていれば Tab で「現在の配備情報を確認」を選び、Enter でその環境の配備版に移動できます。入力前に見出しまたは保存ボタンで環境名の末尾を確認してください。配備版と公開範囲の読み上げ名でも環境名を確認できます。</p>
      <p class="field-hint">実画面で「この環境の入力を削除」を開き、確認文の環境名を照合してから「削除を確定」を選びます。どちらの操作も読み上げ名の末尾で環境を確認できます。</p>
      <div data-entries aria-live="polite"></div>
      <button class="btn btn-ghost" type="button"><span aria-hidden="true">＋ </span>環境を入力<span class="assistive">　demo/checkout quartz CVE-2099-0001</span>${identityContext(rows[2])}</button>
      <section class="deployment-entry" hidden>
        <h2>環境と配備情報 <span class="finding-caption">種別 ${rows[2].assetType}</span></h2>
        <form class="deployment-fields">
          ${deploymentFields}
        </form>
      </section>`;
    const add = el.querySelector('button');
    const panel = el.querySelector('section');
    const form = el.querySelector('form');
    const environment = form.querySelector('#demo-env');
    const error = form.querySelector('#demo-env-error');
    environment.oninput = () => {
      environment.setCustomValidity('');
      error.textContent = '';
    };
    add.onclick = () => {
      panel.hidden = false;
      environment.focus();
    };
    form.onsubmit = (event) => {
      event.preventDefault();
      const fields = new FormData(form);
      const name = environment.value.trim();
      if (!name) {
        error.textContent = '環境名には空白以外の文字を入力してください。';
        environment.setCustomValidity(error.textContent);
        environment.focus();
        return;
      }
      const line = document.createElement('p');
      line.textContent = [name, fields.get('version').trim() || '配備版未確認', fields.get('exposure'), '手入力'].join(' ／ ');
      el.querySelector('[data-entries]').append(line);
      form.reset();
      panel.hidden = true;
      add.textContent = '別の環境を追加';
      add.focus();
    };
    return el;
  },
  play: interaction(async ({ canvas, userEvent }) => {
    await userEvent.click(canvas.getByRole('button', { name: '環境を入力 demo/checkout quartz CVE-2099-0001 種別 filesystem' }));
    await expect(canvas.getByRole('heading', { name: '環境と配備情報 種別 filesystem' })).toBeVisible();
    const environment = canvas.getByLabelText('環境名（必須）');
    const version = canvas.getByLabelText('配備版（任意）');
    await userEvent.type(environment, '　 ');
    await userEvent.click(canvas.getByRole('button', { name: '保存して戻る' }));
    await expect(environment).toHaveFocus();
    await expect(environment).toBeInvalid();
    await expect(canvas.getByRole('alert')).toHaveTextContent('空白以外');
    await expect(version).toHaveAttribute('maxlength', '128');
    await userEvent.clear(environment);
    await userEvent.type(environment, ' 本番　');
    await userEvent.type(version, '　 ');
    await expect(environment).toBeValid();
    await userEvent.click(canvas.getByRole('button', { name: '保存して戻る' }));
    await expect(canvas.getByText(/本番 ／ 配備版未確認/)).toBeVisible();
    await expect(canvas.getByText(/本番 ／ 配備版未確認/).textContent).toBe('本番 ／ 配備版未確認 ／ 未確認 ／ 手入力');
    await expect(canvas.getByRole('button', { name: '別の環境を追加' })).toHaveFocus();
  }),
};

export const SamePackageAlerts = {
  name: '同じパッケージの別アラート',
  args: { action: '配備情報を入力' },
  argTypes: { action: { name: '操作', options: ['環境を入力', '配備情報を入力', '編集・追加'], control: 'select' } },
  render: ({ action }) => {
    const root = document.createElement('div');
    root.className = 'finding-list';
    root.innerHTML = [41, 42].map(number => `
      <article class="finding-item">
        <div class="finding-identity">
          <span>demo/checkout</span>
          <div class="finding-env">
            ${action === '環境を入力' ? '' : '<span>本番</span>'}
            <a class="deployment-edit" href="#record-${number}">${action}<span class="assistive">　demo/checkout quartz CVE-2099-0001</span><span class="assistive">　アラート ${number}</span></a>
          </div>
        </div>
        <h3 id="record-${number}" tabindex="-1">quartz CVE-2099-0001<span class="assistive">　アラート ${number}</span></h3>
      </article>`).join('');
    return root;
  },
  play: interaction(async ({ canvas, args }) => {
    for (const number of [41, 42]) {
      const name = args.action + ' demo/checkout quartz CVE-2099-0001 アラート ' + number;
      await expect(canvas.getByRole('link', { name })).toHaveAttribute('href', '#record-' + number);
    }
  }),
};

export const SameNativeID = {
  name: '同名の Trivy 資産',
  render: () => queue({ view: 'cve', records: [
    rows[1],
    { ...rows[1], id: 'A05', assetType: 'filesystem' },
  ] }),
  play: interaction(async ({ canvas }) => {
    for (const kind of ['container_image', 'filesystem']) {
      const label = canvas.getByText('trivy · ' + kind);
      await expect(label).toBeVisible();
      await expect(label.closest('a')).toHaveTextContent('quartz');
      await expect(label.closest('a')).toHaveTextContent('CVE-2099-0001');
    }
  }),
};

// Keep Dependabot targets distinct when all three actions become 編集・追加.
const deploymentCases = [
  { ...rows[1], id: 'D1', assetType: 'filesystem' },
  { ...rows[1], id: 'D2' },
  { ...rows[1], id: 'D3', asset: 'demo/legacy', assetType: '' },
  { ...rows[0], id: 'D4', assetType: 'repository' },
];

export const DeploymentLinks = {
  name: '通常一覧の環境入力と編集',
  render: () => {
    const states = [
      { alert: {}, state: {} },
      { alert: { alertNumber: 42 }, state: { environment: '検証' } },
      { alert: { asset: 'other/checkout' }, state: { manual: { env: '本番' } } },
    ];
    const records = states.flatMap(({ alert, state }, index) => deploymentCases.map(row => ({
      ...row, ...(row.source === 'dependabot' ? alert : {}),
      id: row.id + '-' + index, environment: '', editable: true, ...state,
    })));
    return queue({ records });
  },
  play: interaction(async ({ canvas, userEvent }) => {
    const articles = canvas.getAllByRole('article');
    await expect(articles).toHaveLength(12);
    const actions = ['環境を入力', '配備情報を入力', '編集・追加'];
    const alerts = [['demo/checkout', 41], ['demo/checkout', 42], ['other/checkout', 41]];
    const suffixes = [' 種別 filesystem', ' 種別 container_image', '', ''];
    for (const [i, article] of articles.entries()) {
      const [asset, edit, detail] = article.querySelectorAll('a');
      const action = actions[Math.floor(i / 4)];
      const assetSuffix = suffixes[i % 4];
      const [repo, number] = alerts[Math.floor(i / 4)];
      const actionSuffix = i % 4 === 3 ? ' アラート ' + number : assetSuffix;
      const nativeID = i % 4 === 3 ? repo : deploymentCases[i % 4].asset;
      await expect(asset).toHaveAccessibleName(nativeID + assetSuffix);
      await expect(edit).toBeVisible();
      await expect(edit).toHaveAccessibleName(action + ' ' + nativeID + ' quartz CVE-2099-0001' + actionSuffix);
      await expect(edit.querySelector('.deployment-label')).toHaveTextContent(i < 4 ? '＋ 環境を入力' : action);
      asset.focus();
      await userEvent.tab();
      await expect(edit).toHaveFocus();
      await userEvent.tab();
      await expect(detail).toHaveFocus();
      await userEvent.tab({ shift: true });
      await expect(edit).toHaveFocus();
    }
    const view = canvas.getByRole('combobox', { name: '観点' });
    for (const mode of ['cve', 'asset', 'list']) {
      await userEvent.selectOptions(view, mode);
      await userEvent.click(canvas.getByRole('button', { name: '切り替え' }));
      for (const [i, action] of actions.entries()) {
        const [repo, number] = alerts[i];
        const name = action + ' ' + repo + ' quartz CVE-2099-0001' + (mode === 'asset' ? '' : ' アラート ' + number);
        await expect(canvas.getByRole('link', { name })).toBeVisible();
      }
    }
    const link = (action, repo, number) => canvas.getByRole('link', {
      name: action + ' ' + repo + ' quartz CVE-2099-0001 アラート ' + number, exact: true,
    });
    for (const [i, [repo, number]] of alerts.entries()) {
      await userEvent.click(link(actions[i], repo, number));
      await userEvent.type(canvas.getByLabelText('配備版（任意）'), 'v' + i);
      const env = canvas.getByLabelText('環境名（必須）');
      await userEvent.clear(env);
      await userEvent.type(env, ' 検証' + i + ' ');
      await userEvent.click(canvas.getByRole('button', { name: '保存して戻る' }));
      await expect(link('編集・追加', repo, number)).toHaveFocus();
    }
    for (const [i, [repo, number]] of alerts.entries()) {
      await userEvent.click(link('編集・追加', repo, number));
      await expect(canvas.getByRole('heading', { name: '環境と配備情報 アラート ' + number })).toHaveFocus();
      await expect(canvas.getByText(repo + ' · dependabot')).toBeVisible();
      await expect(canvas.getByLabelText('環境名（必須）')).toHaveValue('検証' + i);
      await expect(canvas.getByLabelText('配備版（任意）')).toHaveValue('v' + i);
      await userEvent.click(canvas.getByRole('link', { name: '対応一覧へ戻る' }));
    }
  }),
};
