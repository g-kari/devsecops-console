(() => {
  'use strict';
  const element = key => document.getElementById('saved-' + key);
  const form = element('form');
  const output = element('output');
  const status = element('message');
  const version = element('private')?.dataset?.version;
  const extra = ['severity', 'source', 'source_status', 'asset_id', 'cve', 'limit'];
  if (version) extra.push('priority', 'assignment');
  const keys = ['q', 'task', 'environment', 'view', ...extra];
  const unsafe = /(:\/\/|[{}<>=?]|bearer\s|-----BEGIN|(?:password|secret|token|authorization|api[_-]?key)\s*:|gh[pousr]_|github_pat_|lin_api_|xox[baprs]-|sk-[a-z0-9_-]{15,})/i;
  let saved = new Map();
  const picker = element('picker');
  const nameInput = element('name');
  const name = () => nameInput.value.trim().normalize('NFC');
  let pending;
  let activeSearch;
  let returnPicker;
  let showingDeletion = false;
  let remainingNote;

  function clearMessage() {
    status.textContent = '';
    if (showingDeletion) describe();
  }

  function cancel() {
    returnPicker = null;
    if (version) {
      element('catalog-notice').textContent = '';
      element('picker-notice').textContent = '';
    }
    pending?.controller.abort();
    pending = null;
    activeSearch = null;
    output.removeAttribute('aria-busy');
    output.replaceChildren();
    clearMessage();
  }

  function labelTarget(action, target) {
    const button = element(action);
    button.ariaLabel = target ? button.textContent + '（' + target + '）' : null;
  }

  function updateSaveLabel() {
    const overwrite = picker.value && picker.value === name();
    element('save').textContent = overwrite ? '保存条件を上書き' : '条件を一時保存';
    labelTarget('save', overwrite && picker.value);
  }

  function describe() {
    if (remainingNote) {
      remainingNote.replaceWith(element('label'));
      remainingNote = null;
    }
    showingDeletion = false;
    const selected = saved.get(picker.value);
    element('recall').disabled = element('clear').disabled = !selected;
    labelTarget('recall', selected && picker.value);
    labelTarget('clear', selected && picker.value);
    element('label').textContent = selected
      ? '選択中の保存名　' + picker.value + '\n保存中の項目　' + keys.filter(k => selected[k] && k !== 'limit').map(k => element(k).labels[0].textContent).join('・')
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
    personal?.deselect();
  }

  function discard() {
    personal?.forget();
    saved.clear();
    reset();
  }

  function applyTemporary(key, selected, draft) {
    cancel();
    picker.value = key;
    nameInput.value = draft;
    for (const key of keys) element(key).value = selected[key];
    element('extra').open = extra.some(k => k === 'limit' ? selected[k] !== '50' : selected[k]);
  }

  async function restore(recall = false) {
    const key = picker.value;
    const origin = recall ? element('recall') : picker;
    const refocus = personal && document.activeElement === origin;
    if (personal && saved.has(key)) {
      // Recheck before exposing a local term or using it for a new search.
      // Firefox loses the tab position when the check disables the focused picker.
      const loading = personal.load();
      if (refocus) element('access').focus({ preventScroll: !recall });
      const ready = await loading;
      if (ready === undefined) return; // A newer catalog request took over.
      if (refocus && document.activeElement === element('access') && !saved.has(key)) {
        element('refresh').focus();
      }
      if (!ready) return;
    }
    const selected = saved.get(key);
    if (!selected) {
      reset();
      return;
    }
    applyTemporary(key, selected, key);
    describe();
    if (refocus && document.activeElement === element('access')) origin.focus();
    if (recall) search('recall');
  }

  function holdDraft() {
    const entries = saved;
    const writable = personal.writable();
    const draft = nameInput.value;
    const filters = Object.fromEntries(keys.map(key => [key, element(key).value]));
    const selection = [nameInput.selectionStart, nameInput.selectionEnd, nameInput.selectionDirection];
    const focused = document.activeElement === nameInput;
    if (focused) element('access').focus();
    return ready => {
      if (ready === undefined) return; // A newer load took over.
      const refocus = focused && document.activeElement === element('access');
      // Keep the draft detached from the deleted or updated search. The map
      // identifies the session. Check changes in both directions for write access.
      if (!ready || saved !== entries || writable !== personal.writable()) {
        if (refocus) element('refresh').focus();
        return;
      }
      applyTemporary('', filters, draft);
      if (refocus) nameInput.focus();
      nameInput.setSelectionRange(...selection);
    };
  }

  async function recoverRename(key) {
    // load hides the form and only reattaches saved entries for the same session and rights.
    const draft = nameInput.value;
    const origin = document.activeElement;
    const focused = origin === nameInput || origin === element('refresh');
    const selection = [nameInput.selectionStart, nameInput.selectionEnd, nameInput.selectionDirection];
    const loading = personal.load();
    if (focused) element('access').focus();
    if (await loading === undefined) return;
    const refocus = focused && document.activeElement === element('access');
    const selected = saved.get(key);
    if (!selected) {
      if (refocus) element('refresh').focus();
      return;
    }
    applyTemporary(key, selected, draft);
    describe();
    status.textContent = '検索に失敗しました。入力を保持しています。「検索」で再試行してください。';
    if (refocus) {
      origin.focus();
      if (origin === nameInput) nameInput.setSelectionRange(...selection);
    }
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

  async function search(action, offset = 0, item = null) {
    if (personal && !personal.ready()) return;
    // Detach the last successful page while loading, including on repeated retries.
    const previous = action === 'page' && output.lastElementChild;
    cancel();
    const values = item ? { id: item.id, revision: item.revision } : read();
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
    const request = { action, controller: new AbortController() };
    const origin = document.activeElement;
    function reloadOrigin(stale) {
      if (action !== 'private') return null;
      // An empty temporary name has no draft to restore after a conflict.
      if (stale && !nameInput.value && document.activeElement === nameInput) return nameInput;
      return element('open');
    }
    function requireRefresh(message) {
      // The session check may already have blurred the temporarily disabled rerun button.
      const refocus = (action === 'recall' && (origin === element('recall') || origin === document.body)
        && document.activeElement === origin) || (action === 'private' && document.activeElement === element('q'));
      discard();
      status.textContent = message;
      if (refocus) element('refresh').focus();
    }
    pending = request;
    output.setAttribute('aria-busy', 'true');
    status.textContent = '検索中です。';
    // The page button was removed. Keep a focus target until the reader moves on.
    if (action === 'page') status.focus();
    // Retry transport and server failures only, never a rejected or malformed result.
    let retryable = true;
    try {
      // Keep query terms out of browser history, links and URLs.
      const response = await fetch(item ? '/findings/saved/private/results' : '/findings/saved/results', {
        headers: { 'X-Finding-Search': new URLSearchParams({ ...values, offset }).toString() },
        cache: 'no-store',
        redirect: 'error',
        mode: 'same-origin',
        signal: request.controller.signal,
      });
      if (pending !== request) return;
      if (personal && action === 'recall' && response.status >= 500 && nameInput.value !== key) {
        return recoverRename(key);
      }
      if (previous && response.status >= 500) throw new Error();
      retryable = false;
      const stale = item && [404, 409].includes(response.status);
      if (personal && (response.status === 400 || stale)) {
        const restoreDraft = stale && nameInput.value ? holdDraft() : null;
        const ready = await personal.load(null, null, response.status === 400
          ? '検索条件の形式や長さを確認してください。'
          : count => count
            ? '保存内容が変わりました。最新の一覧から選び直してください。'
            : '保存内容が変わりました。本人用の検索は 0 件です。「一覧を再取得」で確認できます。',
          reloadOrigin(stale));
        restoreDraft?.(ready);
        return;
      }
      if (personal && (!response.ok || !personal.matches(response))) {
        requireRefresh('利用者または閲覧範囲を確認できません。一覧を再取得してください。');
        return;
      }
      if (response.status === 400) {
        element('extra').open = true;
        status.textContent = '条件の形式や長さを確認してください。保存内容は変更していません。';
        return;
      }
      if (!response.ok) throw new Error();
      retryable = true;
      const html = await response.text();
      retryable = false;
      if (pending !== request) return;
      const fragment = new DOMParser().parseFromString(html, 'text/html').getElementById('saved-result');
      if (!fragment) throw new Error();
      const links = fragment.querySelectorAll('a');
      const hint = personal && links.length && (item || action === 'save' || action === 'recall')
        && fragment.querySelector('#saved-tab-hint');
      if (hint) {
        hint.textContent = '別タブに移ってこの画面が非表示になると、結果と入力が消えます。戻ったら保存済みの条件を選び直してください。';
      }
      for (const link of links) {
        link.target = '_blank';
        link.rel = 'noopener noreferrer';
        if (hint) link.setAttribute('aria-describedby', hint.id);
      }
      output.replaceChildren(fragment);
      activeSearch = item;
      if (personal && action !== 'history' && (item || window.history.state?.search)) {
        window.history.pushState(item ? { search: item.id, offset } : null, '');
      }
      if (action === 'save') {
        saved.set(key, values);
        refreshPicker(key);
      }
      status.textContent = (action === 'save' ? 'この画面に保存しました。' : '') + element('heading').textContent;
      if (action === 'page' && document.activeElement === status) element('heading').focus();
    } catch {
      if (pending !== request) return;
      if (previous && retryable) {
        const allowed = !personal || await personal.canRestore(item, request.controller.signal);
        if (pending !== request) return;
        if (allowed) {
          const retry = document.createElement('button');
          retry.type = 'button';
          retry.className = 'btn btn-ghost interactive-scale';
          retry.dataset.offset = String(offset);
          retry.textContent = 'ページ移動を再試行';
          output.replaceChildren(retry, previous);
          activeSearch = item;
          status.textContent = 'ページ移動に失敗しました。移動前の' + element('heading').textContent + 'を表示しています。';
          return;
        }
      }
      if (personal) requireRefresh('検索に失敗しました。一覧を再取得してください。');
      else status.textContent = '検索に失敗しました。保存条件は変更していません。もう一度お試しください。';
    } finally {
      if (pending === request) {
        pending = null;
        output.removeAttribute('aria-busy');
      }
    }
  }

  function privateCatalog() {
    const catalog = element('catalog');
    const title = element('title');
    const access = element('access');
    const items = new Map();
    let token;
    let transfer;
    let context;
    let held;

    function catalogSummary() {
      return token ? '本人用の検索は ' + items.size + ' 件です。' : '本人用の検索は閲覧のみです。';
    }

    function buttons() {
      const item = items.get(catalog.value);
      const busy = !!transfer;
      form.inert = !context;
      for (const action of ['run', 'save', 'reset']) element(action).disabled = !context;
      element('refresh').disabled = busy;
      catalog.disabled = busy || !items.size;
      element('open').disabled = busy || !item?.conditions;
      element('delete').disabled = busy || !token || !item;
      title.disabled = element('write').disabled = busy || !token || !!(item && !item.conditions);
      element('write').textContent = item ? '本人用の条件を更新' : '本人用に保存';
      // The title can be an unsaved rename. Actions still target the catalog entry.
      for (const action of ['open', 'write', 'delete']) labelTarget(action, item?.name);
    }

    function deselect() {
      catalog.value = '';
      title.selectedIndex = 0;
      buttons();
    }

    function forget() {
      transfer?.abort();
      transfer = null;
      context = held = null;
      token = null;
      items.clear();
      catalog.replaceChildren();
      access.textContent = '';
      deselect();
    }

    // Detach the map synchronously. Neither a reset nor a late picker event
    // can read it while a catalog request is in flight, including rapid Back
    // and Forward. Only a matching, reauthorized session may reattach it.
    function suspend() {
      const previous = context ? { context, saved, writable: !!token } : held;
      forget();
      held = previous;
      saved = new Map();
      reset();
    }

    function filterValue(values, key) {
      return values.get(key) ?? (key === 'view' ? 'list' : '');
    }

    function select(id) {
      cancel();
      const item = items.get(id);
      catalog.value = item?.id || '';
      buttons();
      if (!id) return;
      form.reset();
      refreshPicker();
      if (!item?.conditions) {
        status.textContent = item ? 'この条件の版または項目は利用できません。' : 'この検索は利用できません。';
        return;
      }
      title.value = item.name;
      const values = new URLSearchParams(item.conditions);
      for (const key of keys) {
        element(key).value = filterValue(values, key);
      }
      element('extra').open = extra.some(k => k === 'limit' ? values.get(k) !== '50' : values.has(k));
      return item;
    }

    function validCatalog(data) {
      return Array.isArray(data.items) &&
        (data.csrf_token === undefined || (typeof data.csrf_token === 'string' && data.csrf_token.length > 0));
    }

    // Recheck the session without resetting the form or moving focus.
    async function canRestore(item, signal) {
      try {
        const response = await fetch('/findings/saved/private', {
          signal, cache: 'no-store', mode: 'same-origin', redirect: 'error',
        });
        if (!response.ok || !personal.matches(response)) return false;
        const data = await response.json();
        if (!validCatalog(data) || (token && !data.csrf_token)) return false;
        return !item || data.items.some(next => next.id === item.id &&
          next.revision === item.revision && next.conditions === item.conditions);
      } catch {
        return false;
      }
    }

    // Serialize a write and the following catalog read so the next operation
    // always uses a fresh one-use token and the committed revision.
    async function load(state = null, command = null, message = '', origin = null, returningFromResults = false) {
      // Tab may reach Update or the query before the result arrives.
      // Move focus before suspend() disables controls and makes the form inert.
      const active = document.activeElement;
      const refocus = origin && (active === origin ||
        (origin === element('open') && (active === element('write') || active === element('q'))));
      // Only carry edits across a successful deletion in the same writable session.
      let restoreDraft;
      if (command?.get('action') === 'delete') {
        const values = new URLSearchParams(items.get(catalog.value).conditions);
        if (nameInput.value || keys.some(key => element(key).value !== filterValue(values, key))) {
          restoreDraft = holdDraft();
        }
      }
      // A smooth focus scroll can outlive the delete response and clip the restored picker.
      const deleting = refocus && origin === element('delete');
      if (refocus) access.focus({ preventScroll: deleting });
      suspend();
      const request = new AbortController();
      transfer = request;
      buttons();
      const options = { signal: request.signal, cache: 'no-store', mode: 'same-origin', redirect: 'error' };
      access.textContent = '本人用の検索を確認中です。';
      if (deleting) access.scrollIntoView({ block: 'nearest', behavior: 'instant' });
      // For ordinary tab switches, compare offsets while the same notice is visible.
      // Firefox can report the disabled temporary picker until after the tab becomes visible.
      const watch = returningFromResults && (active === document.body || (active === picker && picker.disabled));
      const resume = watch && returningFromResults.picker;
      const top = watch && !resume && window.scrollY;
      // Closing a detail tab can shift scrollY as Chrome settles the cleared results.
      // On both success and failure, yield to input even at a scroll boundary.
      const guard = watch || deleting ? new AbortController() : null;
      let revealDeletion = false;
      if (guard) {
        const stop = () => guard.abort();
        for (const type of ['keydown', 'pointerdown', 'wheel', 'touchstart']) {
          window.addEventListener(type, stop, { passive: true, signal: guard.signal });
        }
      }
      const canResume = () => watch && !guard?.signal.aborted && !document.hidden && document.activeElement === document.body;
      let deleted = false;
      try {
        if (command) {
          const response = await fetch('/settings/finding-searches', {
            ...options, method: 'POST', body: command,
            headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
          });
          if (transfer !== request) return;
          if (response.ok) {
            const receipt = await response.json();
            if (transfer !== request) return;
            if (receipt.revision) {
              state = { search: receipt.id, offset: 0 };
              message = '本人用に保存しました。';
            } else {
              if (window.history.state?.search === receipt.id) window.history.replaceState(null, '');
              deleted = true;
              message = '本人用の検索を削除しました。';
              revealDeletion = deleting;
            }
          } else if (response.status === 403) {
            // Another tab may have consumed the one-use token. Read once
            // through the normal gate. Never repeat the rejected command.
            message = '変更は拒否されました。最新の一覧から選び直してください。';
          } else if (response.status === 409) {
            message = '同じ名前があるか、保存内容が変わりました。最新の一覧から選び直してください。';
          } else if (response.status === 400) {
            message = '本人用に保存できない条件があります。入力を確認してください。';
          } else {
            throw new Error();
          }
        }
        const response = await fetch('/findings/saved/private', options);
        if (!response.ok) throw new Error();
        const next = response.headers.get('X-Finding-Context');
        if (typeof next !== 'string' || !/^[a-f0-9]{64}$/.test(next)) throw new Error();
        const data = await response.json();
        if (transfer !== request) return;
        if (!validCatalog(data)) throw new Error();
        token = data.csrf_token;
        if (held) {
          if (held.context === next && (!held.writable || token)) {
            saved = held.saved;
          } else {
            state = null;
            message = '利用者または権限が変わったため、このページの一時保存を消去しました。';
          }
        }
        held = null;
        context = next;
        for (const item of data.items) items.set(item.id, item);
        const optionsList = [null, ...data.items].map(item => {
          const option = document.createElement('option');
          option.value = item?.id || '';
          option.textContent = item ? (item.name || '利用できない条件') + '（更新版 ' + item.revision + '）' : '新しい検索';
          return option;
        });
        // Restoring an expanded draft can move the browser's scroll anchor.
        const manualTop = revealDeletion && guard.signal.aborted ? window.scrollY : null;
        catalog.replaceChildren(...optionsList);
        // Browsers may restore form state after dispatching popstate.
        form.reset();
        refreshPicker();
        transfer = null;
        buttons();
        if (deleted) restoreDraft?.(true);
        access.textContent = typeof message === 'function' ? message(items.size) : message || catalogSummary();
        if (resume && !message && !resume.disabled && canResume()) {
          const notice = resume === catalog ? element('catalog-notice') : element('picker-notice');
          notice.textContent = resume === catalog
            ? '結果を消去しました。保存した検索を選び、「自分の検索を実行」を押してください。'
            : '結果を消去しました。保存した条件を選び、「保存条件で再検索」を押してください。';
          resume.focus({ preventScroll: true });
          resume.scrollIntoView({ block: 'center', behavior: 'instant' });
        }
        if (state?.search) {
          const item = select(state.search);
          if (item) search(command ? 'private' : 'history', state.offset, item);
        }
        if (revealDeletion && !catalog.disabled && document.activeElement === access) {
          if (manualTop !== null) {
            if (window.scrollY !== manualTop) window.scrollTo({ top: manualTop, behavior: 'instant' });
            return true;
          }
          // Keep the completion notice and the next focus ring together on short screens.
          catalog.focus({ preventScroll: true });
          const top = catalog.getBoundingClientRect().top - 5;
          const overflow = access.getBoundingClientRect().bottom - window.innerHeight;
          const shift = Math.min(top, Math.max(0, overflow));
          if (shift) window.scrollBy({ top: shift, behavior: 'instant' });
          return true;
        }
      } catch {
        if (transfer !== request) return;
        const recover = canResume() && (resume || returningFromResults.mayAutoScroll || window.scrollY === top);
        discard();
        access.textContent = '保存状況を確認できません。一覧を再取得してください。';
        if (recover) {
          const refresh = element('refresh');
          refresh.focus({ preventScroll: true });
          if (refresh.getBoundingClientRect().top < 0 || access.getBoundingClientRect().bottom > window.innerHeight) {
            refresh.scrollIntoView({ block: 'center', behavior: 'instant' });
          }
        }
      } finally {
        guard?.abort();
      }
      if (refocus && document.activeElement === access) {
        (catalog.disabled ? element('refresh') : catalog).focus();
      }
      return !!context;
    }

    function change(remove) {
      const item = items.get(catalog.value);
      if (!token || transfer || (remove && !item)) return;
      const command = new URLSearchParams({
        action: remove ? 'delete' : item ? 'update' : 'create',
        revision: item?.revision ?? 0, csrf_token: token,
      });
      if (item) command.set('id', item.id);
      if (!remove) {
        const values = read();
        if (!values) return;
        const listed = key => !values[key] || Array.from(element(key + 's').options).some(o => o.value === values[key]);
        if (values.q || !listed('source') || !listed('environment') ||
            (values.asset_id && !/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/i.test(values.asset_id)) ||
            (values.cve && !/^CVE-\d{4}-\d{4,}$/i.test(values.cve))) {
          access.textContent = '検索語は空にし、検出元・環境・資産 ID・CVE を確認してください。自由入力は一時保存で使えます。';
          return;
        }
        if (values.view === 'list' && !keys.some(k => k !== 'limit' && k !== 'view' && values[k])) {
          access.textContent = '保存する条件を1つ以上選んでください。';
          return;
        }
        const conditions = new URLSearchParams();
        for (const key of keys) if (values[key]) conditions.set(key, values[key]);
        command.set('conditions', conditions.toString());
        command.set('version', version);
        command.set('name', title.value);
      }
      load(null, command, '', remove ? element('delete') : item ? element('write') : null);
    }

    catalog.addEventListener('change', () => {
      if (select(catalog.value)) access.textContent = catalogSummary();
    });
    element('open').addEventListener('click', () => {
      const item = select(catalog.value);
      if (item) search('private', 0, item);
    });
    element('write').addEventListener('click', () => change(false));
    element('delete').addEventListener('click', () => change(true));
    element('refresh').addEventListener('click', () => load(null, null, '', element('refresh')));
    window.addEventListener('popstate', event => load(event.state));
    let leftResults = false;
    document.addEventListener('visibilitychange', () => {
      if (document.hidden) {
        // Leaving during a search also clears the controls near the reader.
        // Firefox can scroll after the request starts when suspend clears a
        // deletion notice or makes the focused query inert. Still yield to input.
        leftResults = pending || output.lastElementChild ? {
          picker: returnPicker,
          mayAutoScroll: showingDeletion || document.activeElement === element('q'),
        } : null;
        suspend();
        return;
      }
      load(null, null, '', null, leftResults);
      leftResults = false;
    });
    return {
      load, forget, deselect, canRestore,
      ready: () => !!context,
      writable: () => !!token,
      matches: response => !!context && response.headers.get('X-Finding-Context') === context,
    };
  }

  const personal = version ? privateCatalog() : null;
  form.noValidate = true;
  form.addEventListener('submit', event => {
    event.preventDefault();
    search('run');
  });
  form.addEventListener('input', event => {
    // Only a temporary save depends on the name. Keep other searches and their results.
    if (event.target !== nameInput || pending?.action === 'save') cancel();
    else if (!pending) clearMessage();
  });
  nameInput.addEventListener('input', updateSaveLabel);
  picker.addEventListener('change', () => restore());
  // After tab restoration Firefox can leave the brand partly above the viewport.
  // Reveal its 3px outline and 2px offset once, without tracking later scrolling.
  document.addEventListener('focusin', ({ target }) => {
    if (!target.matches('.finding-brand:focus-visible')) return;
    const { top, bottom } = target.getBoundingClientRect();
    if (top < 5 && bottom > 0) target.scrollIntoView({ block: 'center', behavior: 'instant' });
  });
  // Native Tab scrolling can leave the distinguishing end of the name offscreen.
  // Check once on keyboard focus so later manual scrolling stays under user control.
  function revealSelection({ target }) {
    if (!target.matches(':focus-visible')) return;
    const button = target.getBoundingClientRect();
    const temporary = target === element('recall') || target === element('clear');
    const label = element(temporary ? 'label' : 'catalog').getBoundingClientRect();
    const ring = 5; // 3px outline plus 2px offset
    if (target === element('clear')) {
      // Centering the button alone can hide the name's suffix at larger text sizes.
      // Keep the ring visible even if the description no longer fits below it.
      const shift = Math.min(button.top - 8, Math.max(0, label.bottom + 8 - window.innerHeight));
      window.scrollTo({ top: window.scrollY + shift, behavior: 'instant' });
      return;
    }
    if (button.top < ring || button.bottom + ring > window.innerHeight ||
        label.top < 0 || label.bottom > window.innerHeight) {
      target.scrollIntoView({ block: 'center', behavior: 'instant' });
    }
  }
  for (const action of ['recall', 'clear']) element(action).addEventListener('focusin', revealSelection);
  if (personal) {
    for (const action of ['open', 'delete']) element(action).addEventListener('focusin', revealSelection);
  }
  element('save').addEventListener('click', () => search('save'));
  element('reset').addEventListener('click', () => {
    reset();
    if (personal && window.history.state?.search) window.history.pushState(null, '');
    element('q').focus();
  });
  element('clear').addEventListener('click', () => {
    const removed = picker.value;
    if (!saved.delete(removed)) return;
    const draft = name() === removed ? '' : nameInput.value;
    // Deleting a name does not change the filters behind completed results.
    if (pending) cancel();
    refreshPicker();
    nameInput.value = draft;
    status.textContent = '保存条件を削除しました。入力はそのままです。';
    const label = element('label');
    // Keep this local receipt bounded even when the picker has many entries.
    const remaining = saved.size <= 2 ? [...saved.keys()] : [];
    showingDeletion = true;
    const receipt = ['一時保存を削除しました。入力はそのままです。', removed, label.textContent];
    label.textContent = [...receipt, ...remaining].join('\n');

    const target = picker.disabled ? element('q') : picker;
    // When the full list cannot fit, keep the deleted suffix and count just above
    // the picker. Leave the remaining names in place until describe() restores the label.
    if (target === picker && label.getBoundingClientRect().bottom - picker.getBoundingClientRect().top + 16 > window.innerHeight) {
      remainingNote = label.cloneNode(false);
      remainingNote.id = 'saved-remaining';
      remainingNote.textContent = remaining.join('\n');
      label.after(remainingNote);
      label.textContent = receipt.join('\n');
      picker.parentElement.before(label);
    }
    target.focus({ preventScroll: true });
    const box = target.getBoundingClientRect();
    const note = label.getBoundingClientRect();
    // Both the query and the relocated picker follow the receipt.
    const top = Math.min(box.top, note.top) - 8;
    const bottom = Math.max(box.bottom, note.bottom) + 8;
    const shift = bottom - top > window.innerHeight
      ? box.bottom + 8 - window.innerHeight
      : Math.min(top, Math.max(0, bottom - window.innerHeight));
    // Firefox adds relative deltas to a pending smooth scroll, even when shift is zero.
    window.scrollTo({ top: window.scrollY + shift, behavior: 'instant' });
  });
  element('recall').addEventListener('click', () => {
    if (!saved.has(picker.value)) return;
    restore(true);
  });
  output.addEventListener('focusin', ({ target }) => {
    // Firefox can leave an asset suffix or CVE offscreen when the link starts in view.
    let identifier;
    if (target.matches('.finding-asset-link:focus-visible')) identifier = target;
    else if (target.matches('.finding-item-main h3 a:focus-visible')) identifier = target.querySelector('.finding-subject');
    else return;
    const rect = identifier.getBoundingClientRect();
    if (rect.top < 0 || rect.bottom > window.innerHeight) {
      target.scrollIntoView({ block: 'nearest', inline: 'nearest' });
    }
  });
  output.addEventListener('click', event => {
    if (personal && event.isTrusted && !event.ctrlKey && !event.metaKey && !event.shiftKey && !event.altKey &&
        event.target.closest('h3 a[aria-describedby="saved-tab-hint"]')) {
      returnPicker = activeSearch ? element('catalog') : picker.value ? picker : null;
    }
    const button = event.target.closest('button[data-offset]');
    if (button) search('page', Number(button.dataset.offset), activeSearch);
  });
  window.addEventListener('pagehide', discard);
  window.addEventListener('pageshow', () => {
    discard();
    personal?.load(window.history.state);
  });
  discard();
  if (!personal) {
    document.addEventListener('visibilitychange', () => {
      if (document.hidden && showingDeletion) clearMessage();
    });
    for (const action of ['run', 'save', 'reset']) element(action).disabled = false;
  }
})();
