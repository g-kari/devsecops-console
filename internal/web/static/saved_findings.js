(() => {
  'use strict';
  const element = key => document.getElementById('saved-' + key);
  const form = element('form');
  const output = element('output');
  const status = element('message');
  const extra = ['severity', 'source', 'source_status', 'asset_id', 'cve', 'limit'];
  const keys = ['q', 'task', 'environment', 'view', ...extra];
  const unsafe = /(:\/\/|[{}<>=?]|bearer\s|-----BEGIN|(?:password|secret|token|authorization|api[_-]?key)\s*:|gh[pousr]_|github_pat_|lin_api_|xox[baprs]-|sk-[a-z0-9_-]{15,})/i;
  const saved = new Map();
  const picker = element('picker');
  const nameInput = element('name');
  const name = () => nameInput.value.trim().normalize('NFC');
  let pending;

  function cancel() {
    pending?.abort();
    pending = null;
    output.removeAttribute('aria-busy');
    output.replaceChildren();
    status.textContent = '';
  }

  function updateSaveLabel() {
    element('save').textContent = picker.value && picker.value === name()
      ? '保存条件を上書き' : '条件を一時保存';
  }

  function describe() {
    const selected = saved.get(picker.value);
    element('recall').disabled = element('clear').disabled = !selected;
    element('label').textContent = selected
      ? '保存中の項目　' + keys.filter(k => selected[k] && k !== 'limit').map(k => element(k).labels[0].textContent).join('・')
      : saved.size ? 'この画面に' + saved.size + '件保存中です。' : '保存した条件はありません。';
    updateSaveLabel();
  }

  function refreshPicker(selected = '') {
    const options = ['', ...saved.keys()].map(key => {
      const option = document.createElement('option');
      option.value = key;
      option.textContent = key || '新しい条件';
      return option;
    });
    picker.replaceChildren(...options);
    picker.value = selected;
    picker.disabled = !saved.size;
    nameInput.value = selected;
    describe();
  }

  function reset() {
    cancel();
    form.reset();
    element('extra').open = false;
    refreshPicker();
  }

  function discard() {
    saved.clear();
    reset();
  }

  function restore() {
    const selected = saved.get(picker.value);
    if (!selected) {
      reset();
      return;
    }
    cancel();
    nameInput.value = picker.value;
    for (const key of keys) element(key).value = selected[key];
    element('extra').open = extra.some(k => k === 'limit' ? selected[k] !== '50' : selected[k]);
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
    const key = name();
    if (action === 'save') {
      if (!key || key.length > 60 || unsafe.test(key) || /[\x00-\x1f\x7f]/.test(key)) {
        status.textContent = '秘密情報やURLを含まない保存名を60文字以内で入力してください。';
        nameInput.focus();
        return;
      }
      if (saved.has(key) && key !== picker.value) {
        status.textContent = '同じ保存名があります。別の名前を入力するか、上書きする条件を選んでください。';
        nameInput.focus();
        return;
      }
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
        saved.set(key, values);
        refreshPicker(key);
      }
      status.textContent = (action === 'save' ? 'この画面に保存しました。' : '') + element('heading').textContent;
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
  nameInput.addEventListener('input', updateSaveLabel);
  picker.addEventListener('change', restore);
  element('save').addEventListener('click', () => search('save'));
  element('reset').addEventListener('click', () => {
    reset();
    element('q').focus();
  });
  element('clear').addEventListener('click', () => {
    if (!saved.delete(picker.value)) return;
    cancel();
    refreshPicker();
    status.textContent = '保存条件を削除しました。入力はそのままです。';
    element('save').focus();
  });
  element('recall').addEventListener('click', () => {
    if (!saved.has(picker.value)) return;
    restore();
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
