import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { chromium } from 'playwright';

const [origin] = process.argv.slice(2);
const duplicateNames = readFileSync(0, 'utf8');
const browser = await chromium.launch({ executablePath: process.env.CHROME_PATH });

// Sample each edge of the actual painted outline, including wrapped links.
async function checkOutline(page, link) {
  const box = await link.boundingBox();
  const clip = { x: Math.floor(box.x) - 6, y: Math.floor(box.y) - 6,
    width: Math.ceil(box.width) + 12, height: Math.ceil(box.height) + 12 };
  const png = await page.screenshot({ clip });
  const edges = await link.evaluate(async (a, data) => {
    const image = new Image();
    image.src = 'data:image/png;base64,' + data;
    await image.decode();
    const canvas = document.createElement('canvas');
    canvas.width = image.width;
    canvas.height = image.height;
    const ctx = canvas.getContext('2d');
    ctx.drawImage(image, 0, 0);
    const color = getComputedStyle(a).outlineColor;
    const painted = (x, y) => {
      const [r, g, b] = ctx.getImageData(x, y, 1, 1).data;
      return 'rgb(' + [r, g, b].join(', ') + ')' === color;
    };
    const w = canvas.width, h = canvas.height;
    const vertical = Array.from({ length: h - 12 }, (_, i) => i + 6);
    const horizontal = Array.from({ length: w - 12 }, (_, i) => i + 6);
    return [vertical.every(y => painted(3, y)), vertical.every(y => painted(w-4, y)),
      horizontal.every(x => painted(x, 3)), horizontal.every(x => painted(x, h-4))];
  }, png.toString('base64'));
  assert.deepEqual(edges, [true, true, true, true]);
}

async function traverse(page, row, type) {
  assert.equal(await row.getByRole('cell').count(), 5);
  const links = row.getByRole('link');
  assert.equal(await links.count(), 3);
  const name = await links.first().evaluate(a => a.firstChild.textContent);
  assert((await row.locator('.finding-caption').first().innerText()).startsWith(type + ' /'));
  assert.equal(await row.getByRole('link', { name: '全 2 件 ' + name + ' ' + type }).count(), 1);
  await links.first().focus();
  for (const [index, key] of [[0], [1, 'Tab'], [2, 'Tab'], [1, 'Shift+Tab'], [0, 'Shift+Tab']]) {
    if (key) await page.keyboard.press(key);
    const metrics = await links.nth(index).evaluate(async a => {
      await new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)));
      const tr = a.closest('tr');
      const wrap = tr.closest('.table-wrap');
      const box = wrap.getBoundingClientRect();
      const style = getComputedStyle(a);
      const ring = parseFloat(style.outlineWidth) + parseFloat(style.outlineOffset);
      const rects = [tr.querySelector('a'), tr.querySelector('.finding-caption'), tr.querySelectorAll('a')[2], a]
        .map(el => el.getBoundingClientRect());
      const visible = rects.every((r, i) => {
        const pad = i === 3 ? ring : 0;
        return r.width > 0 && r.height > 0 &&
          r.left - pad >= Math.max(0, box.left) && r.right + pad <= Math.min(innerWidth, box.right) &&
          r.top - pad >= Math.max(0, box.top) && r.bottom + pad <= Math.min(innerHeight, box.bottom);
      });
      return { x: wrap.scrollLeft, overflow: wrap.scrollWidth - wrap.clientWidth,
        focused: a.matches(':focus-visible') && style.outlineStyle !== 'none' && ring > 0,
        visible, top: rects[0].top, bottom: rects[2].bottom, ring, color: style.outlineColor };
    });
    if (index === 2) console.log(page.viewportSize().width, type, JSON.stringify(metrics));
    assert(metrics.focused && metrics.x === 0 && metrics.overflow === 0 && metrics.visible,
      JSON.stringify({ type, index, metrics }));
    if (page.viewportSize().width <= 768 && key !== 'Shift+Tab') await checkOutline(page, links.nth(index));
  }
}

async function check(width, colorScheme) {
  const page = await browser.newPage({ viewport: { width, height: width === 320 ? 640 : 800 }, colorScheme, serviceWorkers: 'block' });
  page.setDefaultTimeout(5000);
  await page.route('**/*', route => route.request().url().startsWith(origin + '/') ? route.continue() : route.abort());
  const ledger = origin + '/assets';
  await page.goto(ledger);
  const table = page.getByRole('table');
  assert.equal(await table.getByRole('columnheader').count(), 5);
  const session = await page.context().newCDPSession(page);
  const { nodes } = await session.send('Accessibility.getFullAXTree');
  await session.detach();
  const roles = nodes.filter(node => !node.ignored).map(node => node.role.value);
  for (const [role, count] of Object.entries({table: 1, row: 2, columnheader: 5, cell: 5})) {
    assert.equal(roles.filter(value => value === role).length, count, role);
  }
  const rows = table.getByRole('row');
  const row = rows.nth(1);
  const links = row.getByRole('link');
  await links.first().focus();
  await page.keyboard.press('Tab');
  await page.keyboard.press('Tab');
  const afterTabs = await row.evaluate(tr => {
    const wrap = tr.closest('.table-wrap');
    const name = tr.querySelector('a').getBoundingClientRect();
    return { scroll: wrap.scrollLeft, nameRight: name.right, edge: wrap.getBoundingClientRect().left };
  });
  assert(afterTabs.scroll === 0 && afterTabs.nameRight > afterTabs.edge, JSON.stringify(afterTabs));
  await traverse(page, row, 'repository');
  if (width === 1440) assert.equal(await table.evaluate(t => getComputedStyle(t).display), 'table');

  const id = (await links.first().getAttribute('id')).slice('asset-link-'.length);
  for (const index of [0, 1, 2]) {
    await links.first().focus();
    for (let n = 0; n < index; n++) await page.keyboard.press('Tab');
    const target = await links.nth(index).getAttribute('href');
    assert.equal(target, index === 2 ? '/findings?asset_id=' + id :
      '/assets/' + id + '?assets_query=limit%3D50%26offset%3D0' + (index ? '#asset-findings' : ''));
    await Promise.all([page.waitForURL(origin + target), page.keyboard.press('Enter')]);
    await page.goBack();
    assert.equal(page.url(), ledger);
  }
  await page.route(ledger, route => route.fulfill({ contentType: 'text/html; charset=utf-8', body: duplicateNames }));
  await page.goto(ledger);
  await initial(page, 'duplicate');
  await traverse(page, rows.nth(1), 'function');
  await traverse(page, rows.nth(2), 'role');
  await page.close();
}

// Measure before focus or scrolling can bring the first row into view.
async function initial(page, state) {
  const metrics = await page.locator('tbody tr').first().evaluate(row => {
    const links = row.querySelectorAll('a');
    const name = links[0].getBoundingClientRect();
    const count = links[links.length - 1].getBoundingClientRect();
    return { top: name.top, bottom: name.bottom, count: count.bottom, scrollY,
      width: document.documentElement.scrollWidth };
  });
  const { width, height } = page.viewportSize();
  console.log(state, width, metrics);
  assert.equal(metrics.scrollY, 0);
  assert(metrics.width <= width && metrics.top >= 0 && metrics.bottom <= height);
  assert(metrics.count <= height);
}

async function search(width, colorScheme) {
  const page = await browser.newPage({ viewport: { width, height: width === 320 ? 640 : 844 },
    colorScheme, javaScriptEnabled: false, serviceWorkers: 'block' });
  page.setDefaultTimeout(5000);
  await page.route('**/*', route => route.request().url().startsWith(origin + '/') ? route.continue() : route.abort());
  const ledger = origin + '/assets';
  await page.goto(ledger);
  await initial(page, 'normal');
  const query = page.locator('#asset-q');
  const options = page.locator('.asset-options summary');
  const submit = async locator => {
    await Promise.all([page.waitForNavigation(), locator.press('Enter')]);
    assert(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
  };
  await query.fill('aaa');
  await page.keyboard.press('Tab');
  assert(await page.locator('.asset-search-row button').evaluate(el => el.matches(':focus-visible')));
  await page.keyboard.press('Tab');
  assert(await options.evaluate(el => el.matches(':focus-visible')));
  await page.keyboard.press('Enter');
  await page.keyboard.press('Tab');
  const provider = page.locator('#asset-provider');
  assert(await provider.evaluate(el => el.matches(':focus-visible')));
  await provider.fill('github');
  await page.locator('#asset-source').fill('dependabot');
  await submit(provider);
  assert.equal(await query.inputValue(), 'aaa');
  assert.match(await options.innerText(), /Provider＝github.*検出元＝dependabot/);
  assert(await provider.isHidden());
  await initial(page, 'filtered');
  assert.match(await page.locator('tbody a').last().getAttribute('href'), /^\/findings\?asset_id=[^&]+$/);
  await page.goto(page.url() + '&offset=50');
  assert(await page.getByText('このページに資産はありません').isVisible());
  await submit(page.getByRole('button', { name: '検索条件で先頭へ戻る' }));
  assert.equal(new URL(page.url()).searchParams.get('provider'), 'github');
  assert(await page.locator('.asset-ledger').isVisible());
  await query.fill('missing');
  await submit(query);
  assert(await page.getByText('一致する Asset がありません').isVisible());
  await submit(page.locator('[aria-labelledby="asset-filters"] a'));
  assert.equal(page.url(), ledger);
  assert.equal(await query.inputValue(), '');
  assert(await page.locator('.asset-ledger').isVisible());
  await page.close();
}

try {
  for (const width of [390, 320, 768, 1440]) {
    for (const scheme of ['light', 'dark']) {
      await search(width, scheme);
      await check(width, scheme);
    }
  }
} finally {
  await browser.close();
}
