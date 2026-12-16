(() => {
  'use strict';
  const element = key => document.getElementById('saved-' + key);
  const form = element('form');
  const output = element('output');
  const status = element('message');
  const extra = ['severity', 'source', 'source_status', 'asset_id', 'cve', 'limit'];
  const keys = ['q', 'task', 'environment', 'view', ...extra];
  const unsafe = /(:\/\/|[{}<>=?]|bearer\s|-----BEGIN|(?:password|secret|token|authorization|api[_-]?key)\s*:|gh[pousr]_|github_pat_|lin_api_|xox[baprs]-|sk-[a-z0-9_-]{15,})/i;
  let saved = null;
  let pending;

  function cancel() {
    pending?.abort();
    pending = null;
    output.removeAttribute('aria-busy');
    output.replaceChildren();
    status.textContent = '';
  }

  function describe() {
    element('save').textContent = saved ? '保存条件を上書き' : '条件を一時保存';
    element('recall').disabled = element('clear').disabled = !saved;
    element('label').textContent = saved
      ? '保存中の項目　' + keys.filter(k => saved[k] && k !== 'limit').map(k => element(k).labels[0].textContent).join('・')
      : '保存した条件はありません。';
  }

  function reset() {
    cancel();
    form.reset();
    element('extra').open = false;
  }

  function discard() {
    saved = null;
    reset();
    describe();
  }

  function read() {
    const values = {};
    for (const key of keys) {
      const input = element(key);
      const value = input.value.trim();
      if (unsafe.test(value) || !input.validity.valid) {
        if (extra.includes(key)) element('extra').open = true;
        input.focus();
        status.textContent = '入力を確認してください。URL、認証情報、原文の貼り付けには対応していません。';
        return null;
      }
      values[key] = value;
    }
    return values;
  }

  async function search(action, offset = 0) {
    cancel();
    const values = read();
    if (!values) return;
    if (action === 'save' && values.view === 'list' && !keys.some(k => k !== 'limit' && k !== 'view' && values[k])) {
      status.textContent = '保存する条件を1つ以上選んでください。';
      return;
    }
    const request = new AbortController();
    pending = request;
    output.setAttribute('aria-busy', 'true');
    status.textContent = '検索中です。';
    try {
      // Keep query terms out of browser history, links and URLs.
      const response = await fetch('/findings/saved/results', {
        headers: { 'X-Finding-Search': new URLSearchParams({ ...values, offset }).toString() },
        cache: 'no-store',
        redirect: 'error',
        mode: 'same-origin',
        signal: request.signal,
      });
      if (pending !== request) return;
      if (response.status === 400) {
        element('extra').open = true;
        status.textContent = '条件の形式や長さを確認してください。保存内容は変更していません。';
        return;
      }
      if (!response.ok) throw new Error();
      const html = await response.text();
      if (pending !== request) return;
      const fragment = new DOMParser().parseFromString(html, 'text/html').getElementById('saved-result');
      if (!fragment) throw new Error();
      for (const link of fragment.querySelectorAll('a')) {
        link.target = '_blank';
        link.rel = 'noopener noreferrer';
      }
      output.replaceChildren(fragment);
      if (action === 'save') {
        saved = values;
        describe();
      }
      status.textContent = (action === 'save' ? 'この画面に1組保存しました。' : '') + element('heading').textContent;
      if (action === 'page') element('heading').focus();
    } catch {
      if (pending === request) status.textContent = '検索に失敗しました。保存条件は変更していません。もう一度お試しください。';
    } finally {
      if (pending === request) {
        pending = null;
        output.removeAttribute('aria-busy');
      }
    }
  }

  form.noValidate = true;
  form.addEventListener('submit', event => {
    event.preventDefault();
    search('run');
  });
  form.addEventListener('input', cancel);
  element('save').addEventListener('click', () => search('save'));
  element('reset').addEventListener('click', () => {
    reset();
    element('q').focus();
  });
  element('clear').addEventListener('click', () => {
    cancel();
    saved = null;
    describe();
    status.textContent = '保存条件を削除しました。入力はそのままです。';
    element('save').focus();
  });
  element('recall').addEventListener('click', () => {
    if (!saved) return;
    for (const key of keys) element(key).value = saved[key];
    element('extra').open = extra.some(k => k === 'limit' ? saved[k] !== '50' : saved[k]);
    search('recall');
  });
  output.addEventListener('click', event => {
    const button = event.target.closest('button[data-offset]');
    if (button) search('page', Number(button.dataset.offset));
  });
  window.addEventListener('pagehide', discard);
  window.addEventListener('pageshow', discard);
  discard();
  for (const action of ['run', 'save', 'reset']) element(action).disabled = false;
})();
