import assert from 'node:assert/strict';
import { chromium, firefox } from 'playwright';

const origin = process.argv[2];
assert.match(origin, /^http:\/\/127\.0\.0\.1:\d+$/);
assert.ok(process.env.CHROME_PATH);
const name = suffix => 'W'.repeat(59) + suffix;
let count = 0;
await Promise.all([chromium, firefox].map(async engine => {
  const browser = await engine.launch(engine === chromium ? {
    executablePath: process.env.CHROME_PATH,
    args: ['--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1'],
  } : {});
  try {
    for (const width of [320, 1440]) {
      for (const theme of ['light', 'dark']) {
        const page = await browser.newPage({
          viewport: { width, height: width === 320 ? 568 : 900 }, serviceWorkers: 'block',
        });
        page.setDefaultTimeout(6000);
        const requests = [];
        await page.route('**/*', route => {
          const request = route.request();
          requests.push(request.method());
          return new URL(request.url()).origin === origin ? route.continue() : route.abort();
        });
        for (const enter of [false, true]) {
          for (const last of [false, true]) {
            await check(page, requests, theme, enter, last);
            count++;
          }
        }
        await page.close();
      }
    }
  } finally {
    await browser.close();
  }
}));
console.log('PASS temporary delete ' + count);

async function check(page, requests, theme, enter, last) {
  await page.goto(origin + '/findings/saved');
  await page.evaluate(theme => document.documentElement.dataset.theme = theme, theme);
  const field = key => page.locator('#saved-' + key);
  const picker = field('picker');
  await field('q').fill('browser');
  for (const suffix of last ? '乙' : '甲乙丙') {
    await field('name').fill(name(suffix));
    await field('save').click();
    await picker.locator('option[value="' + name(suffix) + '"]').waitFor({ state: 'attached' });
  }
  if (!last) {
    await picker.selectOption(name('乙'));
    await page.waitForFunction(() => document.querySelector('#saved-name').value.endsWith('乙'));
    await field('recall').click();
  }
  await field('result').waitFor();
  await field('name').fill('draft');
  if (enter) {
    await field('q').click();
    await page.keyboard.press('Shift+Tab');
    assert.ok(await field('clear').evaluate(el => document.activeElement === el));
  }
  await page.evaluate(() => {
    const el = key => document.getElementById('saved-' + key);
    window.result = el('result');
    window.measure = () => {
      const active = document.activeElement;
      const style = getComputedStyle(active);
      const box = node => {
        const { top, bottom } = node.getBoundingClientRect();
        return [Math.floor(top), Math.ceil(bottom)];
      };
      const label = el('label');
      const text = label.textContent;
      const suffixes = [...'甲乙丙'].filter(letter => {
        const index = text.indexOf(letter);
        if (index < 0) return false;
        const range = document.createRange();
        range.setStart(label.firstChild, index);
        range.setEnd(label.firstChild, index + 1);
        const rect = range.getBoundingClientRect();
        return rect.width > 0 && rect.left >= 0 && rect.right <= innerWidth && rect.top >= 0 && rect.bottom <= innerHeight;
      });
      return { id: active.id, focus: box(active), ring: style.outlineWidth, offset: style.outlineOffset,
        note: box(label), text, suffixes };
    };
    el('clear').addEventListener('click', () => { window.immediate = window.measure(); }, { once: true });
  });
  const before = requests.length;
  if (enter) await page.keyboard.press('Enter');
  else await field('clear').click();
  await page.waitForTimeout(650);
  const samples = await page.evaluate(() => [window.immediate, window.measure()]);
  assert.equal(requests.length, before);
  assert.ok(await field('result').evaluate(el => el === window.result));
  assert.equal(await field('name').inputValue(), 'draft');
  assert.equal(await field('q').inputValue(), 'browser');
  assert.deepEqual(await picker.locator('option').allTextContents(), last ? ['新しい条件'] : ['新しい条件', name('甲'), name('丙')]);
  assert.ok((await field('catalog').textContent()).includes('初動確認'));
  const { height } = page.viewportSize();
  for (const sample of samples) {
    const { id, focus: [top, bottom], ring, offset, note: [start, end], text, suffixes } = sample;
    assert.equal(id, last ? 'saved-q' : 'saved-picker');
    assert.equal(ring, '3px');
    const margin = parseFloat(ring) + parseFloat(offset);
    assert.ok(top >= margin && bottom + margin <= height && start >= 0 && end <= height, JSON.stringify(sample));
    assert.deepEqual(suffixes, last ? ['乙'] : ['甲', '乙', '丙']);
    assert.equal(text, '一時保存を削除しました。入力はそのままです。\n' + name('乙') + '\n' +
      (last ? '保存した条件はありません。' : 'この画面に2件保存中です。\n' + name('甲') + '\n' + name('丙')));
  }
  if (enter && !last) {
    const y = await page.evaluate(() => scrollY);
    await page.mouse.wheel(0, -100);
    await page.waitForTimeout(400);
    assert.ok(await page.evaluate(() => scrollY) < y);
  }
  await page.keyboard.press('Tab');
  assert.equal(await page.evaluate(() => document.activeElement.id), last ? 'saved-task' : 'saved-q');
}
