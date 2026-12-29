import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { chromium } from 'playwright';

const template = readFileSync(new URL('../../internal/web/templates/settings.html', import.meta.url), 'utf8');
const feedback = template.match(/<script[^>]*id="settings-feedback-js">[\s\S]*?<\/script>/)[0];
const directory = template.match(/<script[^>]*id="settings-directory-js">[\s\S]*?<\/script>/)[0];
const editor = template.match(/<details class="settings-editor">[\s\S]*?<\/details>/)[0];
const newFeed = template.match(/<form method="POST" action="\/settings\/rss\/add"[\s\S]*?<\/form>/)[0];
const rss = template.slice(template.indexOf('<section class="card" id="rss-feeds"'));
const heading = rss.slice(rss.indexOf('<div'), rss.indexOf('<p class="field-hint">'));
const feedFilter = rss.match(/<div class="settings-list-filter" hidden>[\s\S]*?<\/div>/)[0];
const feeds = ['Twin', 'Twin', 'Other'].map((name, i) =>
  `<li class="settings-entry"><strong>${name}</strong>
    <a href="https://example.org/${i}">https://example.org/${i}</a>${editor
    .replaceAll('{{$i}}', String(i)).replaceAll('{{$feed.Name}}', name)
    .replaceAll('{{$feed.URL}}', 'https://example.org/' + i)}</li>`).join('');
const target = template.match(/<form method="POST" action="\/settings\/targets\/add"[\s\S]*?<\/form>/)[0]
  .replace(/{{if [^}]+}} required{{end}}/, '');
const body = `<div class="settings-workspace">
  <nav class="settings-directory"><div class="settings-search"><input id="settings-search">
    <button></button><span role="status"></span></div><div id="settings-links"></div></nav>
  <div class="settings-content">
  <form class="appearance-form"><input name="csrf_token"></form>
  <span id="display-status"></span><span id="general-status"></span><span id="notice-example"></span>
  <form class="settings-general" method="post" action="/settings">
    <input name="notify_min_severity"><input name="notification_interval">
    <button id="settings-save">Save</button><button type="reset">Reset</button>
  </form>${target}${heading}${newFeed}
  <form method="post" action="/other"><button>Other</button></form>
  ${feedFilter}
  <ul id="list-feeds">${feeds}</ul>
  <a href="/next">Next</a></div></div>${directory}${feedback}`;

const browser = await chromium.launch({ executablePath: process.env.CHROME_PATH });
try {
  const page = await browser.newPage();
  page.setDefaultTimeout(4000);
  const posts = [];
  const requests = [];
  await page.route('**/*', route => {
    const request = route.request();
    requests.push(request.url());
    if (request.method() === 'POST') posts.push(new URL(request.url()).pathname);
    return route.fulfill({ contentType: 'text/html; charset=utf-8', body });
  });
  let prompts = 0, accept = false;
  page.on('dialog', async dialog => {
    assert.equal(dialog.type(), 'beforeunload');
    prompts++;
    if (accept) await dialog.accept();
    else await dialog.dismiss();
  });
  const cancel = async action => {
    const before = prompts;
    await action();
    assert.equal(prompts, before + 1);
    assert.deepEqual(posts, []);
  };
  const owner = page.locator('#target-owner');
  const repo = page.locator('#target-repo');
  const interval = page.locator('[name=notification_interval]');
  const add = page.locator('form[action="/settings/targets/add"] button');
  const button = name => page.getByRole('button', { name, exact: true });
  const leave = () => page.locator('a[href="/next"]').click();
  await page.goto('http://localhost/settings');
  await owner.click(); // Native leave prompts require user activation.
  await owner.fill('draft');
  await cancel(leave);
  const reload = async () => {
    const prompt = page.waitForEvent('dialog');
    await page.evaluate(() => { setTimeout(() => location.reload(), 0); });
    await prompt;
  };
  await cancel(reload);
  assert.equal(await owner.inputValue(), 'draft');
  await cancel(() => button('Other').click());
  await interval.fill('17m');
  await cancel(() => add.click());
  await cancel(() => button('Save').click());
  await owner.fill('');
  await cancel(leave);
  assert.equal(await interval.inputValue(), '17m');
  await button('Reset').click();
  await repo.fill('project');
  await cancel(leave);
  await repo.fill('');
  const before = prompts;
  await page.reload();
  await owner.click();
  await owner.fill('explicit');
  await add.click();
  await interval.click();
  await interval.fill('17m');
  await button('Save').click();
  assert.equal(prompts, before);
  assert.deepEqual(posts, ['/settings/targets/add', '/settings']);

  posts.length = 0;
  await page.goto('http://localhost/settings');
  const name = page.locator('#feed-name-1');
  const url = page.locator('#feed-url-0');
  const filter = page.locator('#filter-feeds');
  const save = i => page.locator(`form[action="/settings/rss/${i}/edit"] button[type=submit]`).click();
  for (const summary of await page.locator('summary').all()) await summary.click();
  await name.fill('draft');
  await cancel(leave);
  await filter.fill('Other');
  assert.equal(await page.locator('#list-feeds li:visible').count(), 1);
  await cancel(() => save(2));
  await filter.fill('missing');
  assert.equal(await page.locator('#list-feeds li:visible').count(), 0);
  await cancel(reload);
  await cancel(() => button('Other').click());
  await filter.fill('');
  assert.equal(await name.inputValue(), 'draft');
  await url.fill('https://example.org/new');
  await filter.fill('https://example.org/new');
  assert.equal(await page.locator('#list-feeds li:visible').count(), 0);
  await page.keyboard.press('Tab');
  assert.equal(await page.evaluate(() => document.activeElement.getAttribute('href')), '/next');
  await filter.fill('https://example.org/0');
  assert.equal(await page.locator('#list-feeds li:visible').count(), 1);
  await page.keyboard.press('Tab');
  assert.equal(await page.evaluate(() => document.activeElement.getAttribute('href')), 'https://example.org/0');
  const status = page.locator('.settings-list-filter [role=status]');
  assert.match(await status.innerText(), /編集中の1件が非表示/);
  await filter.clear();
  await page.locator('summary').first().click();
  const initialRequests = requests.length;
  await filter.fill('https://example.org/new');
  assert.match(await filter.ariaSnapshot(), /登録済みの名前（部分一致）またはURL（完全一致）/);
  assert.equal(await status.innerText(), '0件 / 3件（編集中の2件が非表示）');
  await cancel(() => page.getByRole('link', { name: 'レポートを見る' }).click());
  await page.keyboard.press('Tab');
  const resume = button('配信元1のURLに戻る');
  assert.ok(await resume.evaluate(el => el === document.activeElement));
  await page.keyboard.press('Enter');
  assert.ok(await url.evaluate(el => el === document.activeElement));
  assert.equal(await filter.inputValue(), '');
  assert.equal(await url.inputValue(), 'https://example.org/new');
  await filter.fill('Other');
  await button('配信元2の名前に戻る').click();
  assert.ok(await name.evaluate(el => el === document.activeElement));
  assert.equal(await name.inputValue(), 'draft');
  await filter.fill('wi');
  assert.equal(await status.innerText(), '2件 / 3件');
  assert.equal(requests.length, initialRequests);
  await filter.clear();
  await cancel(() => save(0));
  await cancel(() => save(1));
  assert.equal(await url.inputValue(), 'https://example.org/new');
  await page.locator('#list-feeds button[type=reset]').first().click();
  await owner.fill('owner');
  await cancel(() => add.click());
  await cancel(() => save(1));
  await owner.fill('');
  await interval.fill('17m');
  await cancel(() => button('Save').click());
  await cancel(() => save(1));
  await interval.fill('');
  const prior = prompts;
  accept = true;
  await leave();
  await page.waitForURL('**/next');
  accept = false;
  await page.goBack();
  await owner.click();
  assert.equal(prompts, prior + 1);
  assert.equal(await name.inputValue(), 'draft');
  await cancel(leave);
  if (!await name.isVisible()) await page.locator('summary').nth(1).click();
  await name.fill('Twin');
  await page.reload();
  await page.locator('summary').nth(1).click();
  await name.fill('renamed');
  const secondURL = page.locator('#feed-url-1');
  await secondURL.fill('https://example.org/replacement');
  await filter.fill('https://example.org/0');
  assert.equal(await status.innerText(), '1件 / 3件（編集中の1件が非表示）');
  assert.equal(await page.locator('#feed-drafts button').count(), 2);
  await button('配信元2のURLに戻る').click();
  assert.ok(await secondURL.evaluate(el => el === document.activeElement));
  const edit = page.waitForRequest(request => request.method() === 'POST');
  await save(1);
  const data = new URLSearchParams((await edit).postData());
  assert.equal(data.get('name'), 'renamed');
  assert.equal(data.get('url'), 'https://example.org/replacement');
  assert.equal(prompts, prior + 2);
  assert.deepEqual(posts, ['/settings/rss/1/edit']);

  posts.length = 0;
  await page.goto('http://localhost/settings');
  const newName = page.locator('#rss-name');
  const newURL = page.locator('#rss-url');
  const addFeed = () => page.locator('form[action="/settings/rss/add"] button').click();
  await newName.click();
  await newName.fill('New');
  await cancel(reload);
  assert.equal(await newName.inputValue(), 'New');
  await newName.fill('');
  await newURL.fill('https://example.org/new');
  await cancel(leave);
  await cancel(() => button('Other').click());
  await newName.fill('New');
  await page.locator('summary').nth(1).click();
  await name.fill('edited');
  await cancel(addFeed);
  await cancel(() => save(1));
  assert.equal(await name.inputValue(), 'edited');
  await name.fill('Twin');
  accept = true;
  const beforeReturn = prompts;
  await leave();
  await page.waitForURL('**/next');
  accept = false;
  await page.goBack();
  await newName.click();
  assert.equal(prompts, beforeReturn + 1);
  await cancel(leave);
  assert.equal(await newName.inputValue(), 'New');
  assert.equal(await newURL.inputValue(), 'https://example.org/new');
  await newName.fill('');
  await newURL.fill('');
  await page.reload();
  await newName.click();
  await newName.fill('New');
  await newURL.fill('https://example.org/new');
  await addFeed();
  assert.equal(prompts, beforeReturn + 2);
  assert.deepEqual(posts, ['/settings/rss/add']);

  posts.length = 0;
  await page.goto('http://localhost/settings');
  const baseline = requests.length;
  await page.locator('summary').first().click();
  await page.locator('summary').nth(1).click();
  await name.fill('renamed');
  const longURL = 'https://example.org/' + 'a'.repeat(120) + '/' + 'b'.repeat(120);
  await url.fill(longURL);
  await url.press('End');
  await url.press('Control+ArrowLeft');
  await page.keyboard.type('z');
  for (let i = 0; i < 5; i++) await url.press('Shift+ArrowRight');
  const selection = () => url.evaluate(el => [el.selectionStart, el.selectionEnd, el.scrollLeft]);
  const [start, end, left] = await selection();
  assert.equal(end - start, 5);
  assert.ok(left > await url.evaluate(el => el.clientWidth));
  const edited = await url.inputValue();
  await filter.fill('missing');
  assert.doesNotMatch(await page.locator('#feed-drafts').innerText(), /example\.org/);
  await cancel(() => page.getByRole('link', { name: 'レポートを見る' }).click());
  await page.keyboard.press('Tab');
  await page.keyboard.press('Enter');
  assert.deepEqual(await selection(), [start, end, left]);
  await page.keyboard.type('X');
  assert.equal(await url.inputValue(), edited.slice(0, start) + 'X' + edited.slice(end));
  assert.equal(await name.inputValue(), 'renamed');
  assert.equal(requests.length, baseline);
} finally {
  await browser.close();
}
