import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { chromium } from 'playwright';

const layout = readFileSync(new URL('../../internal/web/templates/layout.html', import.meta.url), 'utf8');
const styles = layout.match(/<style>[\s\S]*?<\/style>/)[0];
const navigation = layout.match(/{{block "navigation" .}}([\s\S]*?){{end}}\s*<main/)[1]
  .replace(/{{if consoleNavCurrent "[^"]+"}}aria-current="page"{{end}}/g, '');
const browser = await chromium.launch({ executablePath: process.env.CHROME_PATH });
try {
  const page = await browser.newPage({ viewport: { width: 390, height: 844 } });
  await page.setContent(`<!doctype html>${styles}<body class="findings-console legacy-console">
    ${navigation}<main id="main-content"><input></main>`);
  const toggle = page.locator('.finding-menu summary');
  const nav = page.locator('#console-sections');
  const first = nav.getByRole('link').first();
  const second = nav.getByRole('link').nth(1);
  const input = page.locator('input');
  const session = await page.context().newCDPSession(page);
  async function check(target, open) {
    assert.ok(await target.evaluate(el => el === document.activeElement), `expected focus on ${target}`);
    assert.ok(await target.isVisible());
    assert.equal(await page.locator('.finding-menu').evaluate(el => el.open), open);
    const narrow = page.viewportSize().width <= 900;
    assert.equal(await toggle.isVisible(), narrow || target === toggle);
    assert.equal(await nav.isVisible(), open || !narrow || target === first || target === second);
    const { nodes } = await session.send('Accessibility.getFullAXTree');
    const disclosure = nodes.find(node => node.role.value === 'DisclosureTriangle');
    assert.equal(!!disclosure, narrow || target === toggle);
    assert.equal(nodes.some(node => node.role.value === 'navigation'), await nav.isVisible());
    if (disclosure) {
      assert.equal(disclosure.properties.find(p => p.name === 'expanded')?.value.value, open);
      const temporary = narrow && !open && await nav.isVisible();
      const label = narrow ? (temporary ? 'メニュー一時表示中' : 'メニュー') : '狭い画面のメニュー';
      assert.equal(disclosure.name.value.replace(/\s/g, ''), label);
    }
  }
  async function resize(width, target, open) {
    await page.setViewportSize({ width, height: 844 });
    await page.evaluate(() => new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve))));
    await check(target, open);
  }
  const press = key => page.keyboard.press(key);
  await page.locator('.finding-brand').focus();
  await press('Tab');
  await check(toggle, false);
  await resize(1440, toggle, false);
  await press('Tab');
  await check(first, false);
  await press('Tab');
  await check(second, false);
  await resize(390, second, false);
  await press('Shift+Tab');
  await check(first, false);
  await press('Shift+Tab');
  await check(toggle, false);
  await press('Space');
  await resize(901, toggle, true);
  await resize(900, toggle, true);
  await press('Tab');
  await check(first, true);
  await resize(1440, first, true);
  await resize(390, first, true);
  await press('Shift+Tab');
  await check(toggle, true);
  await press('Enter');
  await check(toggle, false);
  await press('Tab');
  await check(input, false);
  await input.fill('draft');
  await resize(1440, input, false);
  await resize(390, input, false);
  assert.equal(await input.inputValue(), 'draft');
  await press('Shift+Tab');
  await check(toggle, false);
  for (const [small, wide] of [[390, 1440], [900, 901]]) {
    await resize(wide, toggle, false);
    await press('Enter');
    await check(toggle, true);
    await resize(small, toggle, true);
    await resize(wide, toggle, true);
    await press('Space');
    await check(toggle, false);
    await press('Tab');
    await check(first, false);
    await resize(small, first, false);
    await toggle.click();
    await check(toggle, true);
    await press('Enter');
    await check(toggle, false);
    await press('Tab');
    await resize(wide, input, false);
    await resize(small, input, false);
    assert.equal(await input.inputValue(), 'draft');
    await press('Shift+Tab');
    await check(toggle, false);
  }
  await toggle.click();
  await first.evaluate(link => link.setAttribute('aria-current', 'page'));
  for (const width of [320, 1440]) {
    await page.setViewportSize({ width, height: 844 });
    for (const colorScheme of ['light', 'dark']) {
      await page.emulateMedia({ forcedColors: 'active', colorScheme });
      await first.focus();
      for (const [key, focused] of [['Tab', second], ['Shift+Tab', first]]) {
        await press(key);
        assert.ok(await focused.evaluate(el => el.matches(':focus-visible')));
        assert.equal(await first.evaluate(el => getComputedStyle(el).textDecorationLine), 'underline');
        assert.deepEqual(await nav.locator('.nav-link').evaluateAll(links =>
          links.filter(el => getComputedStyle(el).outlineStyle !== 'none').map(el => el.getAttribute('href'))
        ), [await focused.getAttribute('href')], `Only focus should have a ring at ${width}px in ${colorScheme}`);
      }
    }
  }
  console.log('Verified keyboard focus and disclosure labels across console navigation breakpoints');
} finally {
  await browser.close();
}
