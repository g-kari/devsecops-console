// NODE_PATH=design-system/node_modules node scripts/check_repo_csv.cjs
// Requires Go and Playwright Firefox/Chromium (or CHROME_PATH for Chromium).
const assert = require('node:assert/strict');
const { execFileSync } = require('node:child_process');
const { mkdtempSync, readFileSync, rmSync, writeFileSync } = require('node:fs');
const { tmpdir } = require('node:os');
const { join, resolve } = require('node:path');
const { chromium, firefox } = require('playwright-core');

const url = 'http://127.0.0.1:38971/?view=repo';

function dashboard() {
  const cwd = resolve(__dirname, '..');
  const tmp = mkdtempSync(join(tmpdir(), 'repo-csv-'));
  try {
    const overlay = join(tmp, 'overlay.json');
    const result = join(tmp, 'dashboard.html');
    writeFileSync(overlay, JSON.stringify({ Replace: {
      [join(cwd, 'internal/web/repo_csv_fixture_test.go')]: join(cwd, 'internal/web/testdata/repo_csv_fixture.go'),
    } }));
    execFileSync('go', ['test', '-overlay', overlay, './internal/web', '-run', '^TestRepoCSVFixture$',
      '-args', '-repo-csv-output', result], { cwd, stdio: 'inherit' });
    return readFileSync(result, 'utf8');
  } finally {
    rmSync(tmp, { recursive: true });
  }
}

function geometry(button) {
  const group = button.closest('details');
  const target = group.querySelector('.cve-pkg');
  const text = target.firstChild;
  const end = text.data.indexOf('/');
  const range = new Range();
  range.setStart(text, end - 1);
  range.setEnd(text, end);
  const letter = range.getBoundingClientRect();
  const box = group.getBoundingClientRect();
  const meta = group.querySelector('.cve-summary-meta').getBoundingClientRect();
  const rect = button.getBoundingClientRect();
  const style = getComputedStyle(button);
  const ring = parseFloat(style.outlineWidth) + parseFloat(style.outlineOffset);
  const label = target.getBoundingClientRect();
  const inside = (r, pad) => r.left - pad >= Math.max(0, box.left)
    && r.right + pad <= Math.min(innerWidth, box.right)
    && r.top - pad >= Math.max(0, box.top)
    && r.bottom + pad <= Math.min(innerHeight, box.bottom);
  return {
    letter: [letter.left, letter.top, letter.right, letter.bottom],
    visible: inside(letter, 0) && letter.width > 0 &&
      document.elementFromPoint(letter.x + letter.width / 2, letter.y + letter.height / 2) === target,
    separate: label.right <= meta.left || label.bottom <= meta.top,
    focus: button.matches(':focus-visible') && ring > 0 && inside(rect, ring),
    button: [rect.left, rect.top, rect.right, rect.bottom], ring,
  };
}

async function check(page, width, colorScheme, suffix, reverse) {
  await page.setViewportSize({ width, height: 800 });
  await page.emulateMedia({ colorScheme });
  await page.goto(url);
  const target = 'W'.repeat(38) + suffix + '/shared';
  const group = page.locator('details[data-key="repo:' + target + '"]');
  const button = group.getByRole('button', { name: 'CSVコピー ' + target, exact: true });
  assert.equal(await button.count(), 1);
  await group.locator(reverse ? 'summary form button' : 'summary').focus();
  // Let the starting control finish smooth scrolling before the measured keypress.
  await page.evaluate(async () => {
    let previous = scrollY;
    const deadline = performance.now() + 3000;
    for (let stable = 0; stable < 4;) {
      await new Promise(requestAnimationFrame);
      if (performance.now() > deadline) throw new Error('Starting scroll did not settle');
      stable = scrollY === previous ? stable + 1 : 0;
      previous = scrollY;
    }
  });
  await page.keyboard.press(reverse ? 'Shift+Tab' : 'Tab');
  for (const phase of ['tab', 'settled', 'enter']) {
    if (phase === 'settled') await page.waitForTimeout(300);
    if (phase === 'enter') {
      assert.deepEqual(await page.evaluate(() => window.copies), []);
      assert.ok(await page.evaluate(() => navigator.clipboard === window.mockClipboard));
    }
    const state = await button.evaluate(geometry);
    assert.ok(state.visible && state.separate && state.focus,
      JSON.stringify({ width, colorScheme, suffix, reverse, phase, state }));
  }
  await page.keyboard.press('Enter');
  const repo = 'https://github.com/' + target;
  assert.deepEqual(await page.evaluate(() => window.copies), [
    'リポジトリ,公開URL,リポジトリURL,ブランチ,トップコントリビューター,DependabotURL,コントリビューター一覧\n' +
    'shared,,' + repo + ',main,,' + repo + '/security/dependabot/7,',
  ]);
}

async function run(engine, html) {
  const browser = await engine.launch(engine === chromium ? { executablePath: process.env.CHROME_PATH } : {});
  try {
    const page = await browser.newPage({ serviceWorkers: 'block' });
    await page.route('**/*', route => route.request().url() === url
      ? route.fulfill({ contentType: 'text/html', body: html }) : route.abort());
    await page.addInitScript(() => {
      window.copies = [];
      window.mockClipboard = { writeText: async csv => window.copies.push(csv) };
      Object.defineProperty(navigator, 'clipboard', { value: window.mockClipboard });
    });
    const passed = new Set();
    for (const width of [320, 761, 900, 1440]) {
      for (const theme of ['light', 'dark']) {
        for (const suffix of ['a', 'b']) {
          for (const reverse of [false, true]) {
            const key = JSON.stringify([width, theme, suffix, reverse]);
            assert.ok(!passed.has(key), `Duplicate ${engine.name()} case: ${key}`);
            await check(page, width, theme, suffix, reverse);
            passed.add(key);
          }
        }
      }
    }
    assert.equal(passed.size, 32);
    console.log(engine.name(), 'passed', passed.size);
  } finally {
    await browser.close();
  }
}

(async () => {
  const html = dashboard();
  for (const engine of [firefox, chromium]) await run(engine, html);
})();
