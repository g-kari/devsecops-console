import assert from 'node:assert/strict';

export async function checkRssDrafts(page, base, theme, checkShortcutFocus) {
  const url = new URL('iframe.html?id=members--rss-drafts&viewMode=story', base);
  url.searchParams.set('globals', 'theme:' + theme);
  await page.goto(url.href);
  await page.locator('[data-interaction-ready="members--rss-drafts"]').waitFor();
  // Let Storybook load its accessibility bundle before recording user actions.
  await page.waitForLoadState('networkidle');
  assert.equal(await page.locator('html').getAttribute('data-theme'), theme);
  const requests = [];
  const record = request => requests.push(request.url());
  page.on('request', record);
  const filter = page.getByRole('searchbox', { name: '登録済みの名前（部分一致）またはURL（完全一致）で絞り込む', exact: true });
  const draft = 'https://example.org/new';
  const first = page.getByRole('textbox', { name: 'RSS / Atom URL（配信元1「Twin」）', exact: true });
  const second = page.getByRole('textbox', { name: 'フィード名（配信元2「Twin」）', exact: true });
  const edit = i => page.getByLabel('名前・URLを編集（配信元' + i + '「Twin」）', { exact: true });
  for (const [i, field, value] of [[1, first, draft], [2, second, 'draft']]) {
    await edit(i).press('Enter');
    await field.fill(value);
    await edit(i).press('Enter');
  }
  async function search(value, count, hidden) {
    await filter.fill(value);
    assert.equal(await page.locator('#list-feeds li:visible').count(), count);
    const note = hidden ? '（編集中の' + hidden + '件が非表示）' : '';
    assert.equal(await page.locator('#rss-feeds [role=status]').innerText(), count + '件 / 3件' + note);
  }
  await search('wi', 2, 0);
  await search('https://example.org/', 0, 2);
  await search('https://example.org/0', 1, 1);
  assert.equal(await page.locator('#list-feeds li:visible a').innerText(), 'https://example.org/0');
  await search('https://example.org/1', 1, 1);
  assert.match(await page.locator('#list-feeds li:visible').innerText(), /^配信元2 Twin/);
  await search(draft, 0, 2);
  const report = page.getByRole('link', { name: 'レポートを見る', exact: true });
  for (const [label, field, tabs] of [['配信元1のURLに戻る', first, 1], ['配信元2の名前に戻る', second, 2]]) {
    const cancel = page.waitForEvent('dialog').then(async dialog => {
      await dialog.dismiss();
      assert.equal(dialog.type(), 'confirm');
    });
    await Promise.all([cancel, report.press('Enter')]);
    assert.equal(await filter.inputValue(), draft);
    for (let i = 0; i < tabs; i++) await page.keyboard.press('Tab');
    const button = page.getByRole('button', { name: label, exact: true });
    await checkShortcutFocus(button);
    await page.keyboard.press('Enter');
    assert.ok(await field.evaluate(node => node === document.activeElement));
    const row = page.locator('#list-feeds li').filter({ has: field });
    assert.ok((await row.innerText()).startsWith(label.split('の')[0] + ' Twin'));
    assert.equal(await filter.inputValue(), '');
    assert.equal(await page.locator('#feed-url-0').inputValue(), draft);
    assert.equal(await page.locator('#feed-name-1').inputValue(), 'draft');
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
    await search(draft, 0, 2);
  }
  page.off('request', record);
  assert.deepEqual(requests, []);
  assert.equal(page.url(), url.href);
}
