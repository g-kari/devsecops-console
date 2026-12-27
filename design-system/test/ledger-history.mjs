import assert from 'node:assert/strict';
import { webkit } from 'playwright';

const start = process.argv[2] + '/assets?limit=20&provider=github&q=service';
const failures = [];

async function position(page) {
  return page.evaluate(async () => {
    await new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)));
    const link = document.activeElement;
    const { x, y, width, height } = link.getBoundingClientRect();
    return {
      scroll: scrollY, x, y, width, height,
      focus: link.id || link.rel || link.tagName,
      visible: x + width > 0 && x < innerWidth && y + height > 0 && y < innerHeight,
      type: performance.getEntriesByType('navigation')[0]?.type,
      persisted: window.persisted,
    };
  });
}

async function turn(page, rel) {
  const link = page.locator(`nav.pagination [rel=${rel}]`);
  await link.focus();
  await link.scrollIntoViewIfNeeded();
  const before = await position(page);
  assert.equal(before.focus, rel);
  assert.ok(before.visible);
  const target = await link.evaluate(a => a.href);
  await page.keyboard.press('Enter');
  await page.waitForURL(target);
  const query = new URL(target).searchParams;
  assert.equal(query.get('provider'), 'github');
  assert.equal(query.get('q'), 'service');
  assert.equal(query.get('limit'), '20');
  const after = await position(page);
  assert.equal(after.focus, await page.locator('[name=asset-first]').getAttribute('id'));
  assert.ok(after.visible);
  return { before, after };
}

async function check(browser, width, forcedColors) {
  const page = await browser.newPage({
    viewport: { width, height: 700 }, forcedColors, reducedMotion: 'reduce',
  });
  try {
    await page.addInitScript(() => addEventListener('pageshow', e => window.persisted = e.persisted));
    await page.goto(start);
    const second = await turn(page, 'next');
    const third = await turn(page, 'next');
    await page.goBack();
    const back = await position(page);
    await page.goForward();
    const forward = await position(page);
    await page.goBack();
    const returned = await position(page);
    const url = page.url();
    await page.keyboard.press('Enter');
    if (returned.focus !== 'BODY') await page.waitForURL(u => u.href !== url);
    console.log(width, forcedColors, JSON.stringify({ second, third, back, forward, returned, opened: page.url() }));
    for (const [actual, expected] of [[back, third.before], [forward, third.after], [returned, third.before]]) {
      if (!actual.visible || Math.abs(actual.scroll - expected.scroll) > 1) failures.push(actual);
    }
    if (page.url() !== url && returned.focus !== 'next') {
      failures.push(page.url());
      return;
    }
    await turn(page, 'prev');
    const row = page.locator('tbody a[id^=asset-link-]').nth(2);
    const id = await row.getAttribute('id');
    await row.press('Enter');
    const list = page.locator('a[href*="#asset-link-"]');
    await list.press('Enter');
    await page.waitForURL(u => u.hash === '#' + id);
    assert.equal((await position(page)).focus, id);
  } finally {
    await page.context().close();
  }
}

const browser = await webkit.launch();
try {
  for (const width of [375, 1280]) {
    for (const colors of ['none', 'active']) await check(browser, width, colors);
  }
} finally {
  await browser.close();
}
assert.deepEqual(failures, []);
