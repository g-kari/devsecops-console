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
    // Headless Chrome can otherwise complete a requested smooth scroll synchronously.
    ignoreDefaultArgs: ['--disable-smooth-scrolling'],
    args: ['--enable-smooth-scrolling', '--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1'],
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
          // Keep the original middle and last deletions, plus a moving viewport.
          const extra = width === 320 ? (enter ? 4 : 3) : (enter ? 1 : 4);
          for (const remaining of [extra, 2, 0]) {
            await check(page, requests, theme, enter, remaining);
            count++;
          }
          // Exercise both inputs for each enlarged receipt across the two themes.
          if (width === 320) {
            for (const remaining of enter === (theme === 'dark') ? [0, 1] : [2, 3]) {
              await check(page, requests, theme, enter, remaining, true);
              count++;
            }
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

async function check(page, requests, theme, enter, remaining, enlarged = false) {
  const last = remaining === 0;
  const names = last ? '乙' : '甲乙丙丁戊'.slice(0, remaining + 1);
  const kept = [...names.replace('乙', '')].map(name);
  await page.goto(origin + '/findings/saved');
  await page.evaluate(theme => document.documentElement.dataset.theme = theme, theme);
  const field = key => page.locator('#saved-' + key);
  const picker = field('picker');
  await field('q').fill('browser');
  for (const suffix of names) {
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
  if (enlarged) {
    await page.addStyleTag({ content: '#saved-clear, #saved-label, #saved-remaining { font-size: 1.75rem !important }' });
  } else if (enter && remaining === 2 && page.viewportSize().width === 320) {
    await checkDeleteTarget(page, field, requests);
  }
  if (enter) {
    await field('q').click();
    await page.keyboard.press('Shift+Tab');
    assert.ok(await field('clear').evaluate(el => document.activeElement === el));
  }
  await page.evaluate(remaining => {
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
      const count = new Range();
      const start = text.indexOf('乙') + 2;
      count.setStart(label.firstChild, start);
      count.setEnd(label.firstChild, text.indexOf('。', start) + 1);
      const suffixes = [...'甲乙丙'].filter(letter => {
        const index = text.indexOf(letter);
        if (index < 0) return false;
        const range = document.createRange();
        range.setStart(label.firstChild, index);
        range.setEnd(label.firstChild, index + 1);
        const rect = range.getBoundingClientRect();
        return rect.width > 0 && rect.left >= 0 && rect.right <= innerWidth && rect.top >= 0 && rect.bottom <= innerHeight;
      });
      return {
        count: box(count), size: getComputedStyle(label).fontSize,
        left: active.getBoundingClientRect().left, right: active.getBoundingClientRect().right,
        candidates: el('remaining')?.innerText || '',
        id: active.id, focus: box(active), ring: style.outlineWidth, offset: style.outlineOffset,
        line: style.outlineStyle, color: style.outlineColor, note: box(label), text, suffixes,
      };
    };
    if (remaining >= 3) {
      el('clear').scrollIntoView({ block: 'center', behavior: 'instant' });
      // A native smooth scroll can still be running when the delete handler sees zero shift.
      el('clear').addEventListener('click', () => window.scrollBy({ top: 320, behavior: 'smooth' }),
        { capture: true, once: true });
    }
    el('clear').addEventListener('click', () => { window.immediate = window.measure(); }, { once: true });
  }, remaining);
  const before = requests.length;
  if (enter) await page.keyboard.press('Enter');
  else await field('clear').click();
  await page.waitForTimeout(670);
  // Read the preserved state in the same snapshot as the settled geometry.
  const state = await page.evaluate(() => {
    const el = key => document.getElementById('saved-' + key);
    return {
      samples: [window.immediate, window.measure()],
      sameResult: el('result') === window.result,
      draft: el('name').value, query: el('q').value,
      names: [...el('picker').options].map(option => option.textContent),
      catalog: el('catalog').textContent,
    };
  });
  assert.equal(requests.length, before);
  assert.ok(state.sameResult);
  assert.equal(state.draft, 'draft');
  assert.equal(state.query, 'browser');
  assert.deepEqual(state.names, ['新しい条件', ...kept]);
  assert.ok(state.catalog.includes('初動確認'));
  const { height } = page.viewportSize();
  for (const sample of state.samples) {
    const { id, focus: [top, bottom], ring, offset, note: [start, end], text, suffixes } = sample;
    assert.equal(id, last ? 'saved-q' : 'saved-picker');
    assert.equal(ring, '3px');
    assert.equal(sample.line, 'solid', JSON.stringify(sample));
    assert.notEqual(sample.color, 'rgba(0, 0, 0, 0)');
    const margin = parseFloat(ring) + parseFloat(offset);
    assert.ok(top >= margin && bottom + margin <= height, JSON.stringify(sample));
    assert.ok(sample.left >= margin && sample.right + margin <= page.viewportSize().width, JSON.stringify(sample));
    if (enlarged) {
      assert.equal(sample.size, '28px');
      assert.ok(suffixes.includes('乙') && sample.count[0] >= 0 && sample.count[1] <= height, JSON.stringify(sample));
    } else {
      assert.ok(start >= 0 && end <= height, JSON.stringify(sample));
      assert.deepEqual(suffixes, remaining <= 2 ? [...names] : ['乙']);
    }
    assert.equal([text, sample.candidates].filter(Boolean).join('\n'), '一時保存を削除しました。入力はそのままです。\n' + name('乙') + '\n' +
      (last ? '保存した条件はありません。' : 'この画面に' + remaining + '件保存中です。') +
      (remaining && remaining <= 2 ? '\n' + kept.join('\n') : ''));
  }
  if (enter && !last) {
    const y = await page.evaluate(() => scrollY);
    await page.mouse.wheel(0, -100);
    await page.waitForTimeout(400);
    assert.ok(await page.evaluate(() => scrollY) < y);
  }
  await page.keyboard.press('Tab');
  assert.equal(await page.evaluate(() => document.activeElement.id), last ? 'saved-task' : 'saved-q');
  if (remaining >= 3) {
    await field('run').click();
    await page.waitForFunction(() => document.querySelector('#saved-result') &&
      document.querySelector('#saved-result') !== window.result);
    assert.ok(await field('message').textContent());
  } else {
    await field('name').fill('next');
    assert.ok(await field('result').evaluate(el => el === window.result));
    assert.equal(await field('name').inputValue(), 'next');
  }
  assert.equal(await field('remaining').count(), 0);
  assert.ok(!(await field('label').textContent()).includes('乙'));
}

async function checkDeleteTarget(page, field, requests) {
  // Double the text alone, keeping the viewport and rem-based spacing unchanged.
  const style = await page.addStyleTag({ content: '#saved-clear, #saved-label { font-size: 1.75rem !important }' });
  const before = requests.length;
  const button = field('clear');
  await button.evaluate(el => {
    window.targetVisible = () => {
      const label = document.querySelector('#saved-label').firstChild;
      const index = label.data.indexOf('乙');
      const range = new Range();
      range.setStart(label, index);
      range.setEnd(label, index + 1);
      const suffix = range.getBoundingClientRect();
      range.selectNodeContents(el);
      const text = range.getBoundingClientRect();
      const box = el.getBoundingClientRect();
      const style = getComputedStyle(el);
      return el.matches(':focus-visible') && getComputedStyle(el).fontSize === '28px' &&
        style.outlineWidth === '3px' && style.outlineOffset === '2px' && style.outlineStyle === 'solid' &&
        text.width > 0 && text.left >= 0 && text.right <= innerWidth && text.top >= 0 && text.bottom <= innerHeight &&
        getComputedStyle(label.parentElement).fontSize === '28px' &&
        box.left >= 5 && box.right <= innerWidth - 5 && box.top >= 5 && box.bottom <= innerHeight - 5 &&
        suffix.width > 0 && suffix.left >= 0 && suffix.right <= innerWidth &&
        suffix.top >= 0 && suffix.bottom <= innerHeight;
    };
    el.addEventListener('focusin', () => { window.atFocus = window.targetVisible(); });
  });
  await field('picker').focus();
  await page.keyboard.press('Tab');
  for (const key of ['Tab', 'Shift+Tab']) {
    await page.keyboard.press(key);
    assert.ok(await page.evaluate(() => window.atFocus), key);
    await page.waitForTimeout(670);
    assert.ok(await page.evaluate(() => window.targetVisible()), key);
    assert.equal(await button.getAttribute('aria-label'), '保存条件を削除（' + name('乙') + '）');
    if (key === 'Tab') {
      await page.keyboard.press('Tab');
      assert.ok(await field('q').evaluate(el => el === document.activeElement));
      assert.equal(await field('picker').inputValue(), name('乙'));
    }
  }
  // Reverse Tab while Chrome would still be scrolling to the query field.
  for (const delay of [50, 60, 70]) {
    await field('label').evaluate(el => el.scrollIntoView({ block: 'end', behavior: 'instant' }));
    assert.ok(await page.evaluate(() => window.targetVisible()));
    await page.keyboard.press('Tab');
    await page.waitForTimeout(delay);
    await page.keyboard.press('Shift+Tab');
    assert.ok(await page.evaluate(() => window.atFocus), 'return after ' + delay);
    await page.waitForTimeout(670);
    assert.ok(await page.evaluate(() => window.targetVisible()), 'settled after ' + delay);
  }
  assert.equal(requests.length, before);
  await style.evaluate(el => el.remove());
}
