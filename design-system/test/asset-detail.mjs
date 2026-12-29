import assert from 'node:assert/strict';
import { chromium } from 'playwright';

const [origin, normal, long] = process.argv.slice(2);
const browser = await chromium.launch({ executablePath: process.env.CHROME_PATH });

async function check(width, colorScheme, javaScriptEnabled = true) {
  const page = await browser.newPage({ viewport: { width, height: 844 }, colorScheme, javaScriptEnabled, serviceWorkers: 'block' });
  page.setDefaultTimeout(4000);
  await page.route('**/*', route => new URL(route.request().url()).origin === origin ? route.continue() : route.abort());
  const cdp = await page.context().newCDPSession(page);
  async function activate(link) {
    for (let i = 0; i < 40 && !await link.evaluate(a => a === document.activeElement); i++) {
      await page.keyboard.press('Tab');
    }
    assert(await link.evaluate(a => a === document.activeElement && a.matches(':focus-visible')));
    await page.keyboard.press('Enter');
  }
  await page.goto(origin + '/assets');
  const paths = await page.locator('a[id^=asset-link]').evaluateAll(links => links.map(a => a.pathname));
  assert.equal(paths.length, 2);
  for (const [path, query, total, id] of [
    [paths[0], '', 1, normal], [paths[1], '', 1, long],
    [paths[0], '?q=absent', 0], [paths[0], '?offset=50', 1, normal],
  ]) {
    const response = await page.goto(origin + path + query);
    assert.equal(response.status(), 200);
    if (query.startsWith('?offset')) assert.equal(new URL(page.url()).searchParams.get('offset'), '0');
    const name = id === long ? 'example/' + 'longname'.repeat(11) : 'example/aaa';
    const target = page.locator(id ? '.finding-item h3 a' : '.finding-empty h3').first();
    const box = await target.boundingBox();
    console.log(width, colorScheme, javaScriptEnabled, query || (id === normal ? 'normal' : 'long'), box.y, box.y + box.height,
      await page.locator('#asset-findings').evaluate(a => a.getBoundingClientRect().top));
    assert(box.y >= 0 && box.y + box.height <= 844);
    assert(await page.evaluate(() => scrollY === 0 && document.documentElement.scrollWidth <= innerWidth));
    const count = page.locator('#asset-findings + span');
    for (const item of [page.locator('main h1'), count, target]) {
      assert(await item.evaluate(el => {
        const r = el.getBoundingClientRect();
        return r.top >= 0 && r.bottom <= innerHeight && r.left >= 0 && r.right <= innerWidth &&
          el.contains(document.elementFromPoint(r.x + r.width / 2, r.y + r.height / 2));
      }));
    }
    assert((await count.innerText()).includes(`検索に一致 ${total} 件`));
    assert.equal(await page.locator('main h1').innerText(), name);
    const { nodes } = await cdp.send('Accessibility.getFullAXTree');
    const names = role => nodes.filter(n => n.role.value === role).map(n => n.name.value);
    assert(names('heading').includes(name));
    assert(names('StaticText').some(text => text.includes(`検索に一致 ${total} 件`)));
    if (id) {
      const href = '/findings/' + id;
      assert.equal(await target.getAttribute('href'), href);
      assert(names('link').some(text => text.includes(name) && text.includes('dependabot') &&
        text.includes('CVE-2099-0001') && text.includes('アラート ' + (id === long ? 2 : 1))));
      await Promise.all([page.waitForURL(origin + href), activate(target)]);
      assert((await page.locator('main h1').innerText()).includes('synthetic-package'));
    } else {
      assert(names('heading').includes('このページに該当 Finding はありません'));
      assert.equal(await page.locator('.finding-item').count(), 0);
      await activate(page.locator('#asset-identity'));
      assert.equal(await page.locator('.finding-facts dt').count(), 6);
      assert(await page.locator('.finding-facts').isVisible());
      await activate(page.locator('[aria-labelledby=asset-findings] summary').first());
      assert(await page.locator('[aria-labelledby=asset-findings] .finding-section-note').isVisible());
    }
  }
  await page.close();
}

try {
  for (const width of [390, 320, 768, 1440]) {
    for (const scheme of ['light', 'dark']) await check(width, scheme);
  }
  await check(390, 'light', false);
} finally {
  await browser.close();
}
