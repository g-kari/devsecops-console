import assert from 'node:assert/strict';
import { chromium } from 'playwright';

const origin = process.argv[2];
const gets = () => fetch(origin + '/gets').then(r => r.json());
const failures = [];
for (const cached of [true, false]) {
  const browser = await chromium.launch({
    executablePath: process.env.CHROME_PATH,
    channel: 'chromium',
    args: ['--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1'],
    ignoreDefaultArgs: cached ? ['--disable-back-forward-cache'] : [],
  });
  try {
    console.log(browser.version());
    for (const width of [320, 1440]) for (const colorScheme of ['light', 'dark']) {
      const context = await browser.newContext({ viewport: { width, height: 800 }, colorScheme });
      await context.route('**/*', route => new URL(route.request().url()).origin === origin ? route.continue() : route.abort());
      context.setDefaultTimeout(10000);
      const page = await context.newPage();
      const settings = await context.newPage();
      await settings.goto(origin + '/settings#observed-repos', { waitUntil: 'domcontentloaded' });
      const exclude = settings.getByRole('button', { name: 'team-00/service を対象外にする', exact: true });
      const include = settings.getByRole('button', { name: 'team-00/service の監視を再開', exact: true });
      await exclude.click();
      await include.waitFor();
      await page.addInitScript(() => {
        window.measure = () => {
          const status = document.querySelector('.board-history');
          const r = status?.getBoundingClientRect();
          const visible = !!r && r.left >= 0 && r.right <= innerWidth && r.top >= 0 && r.bottom <= innerHeight &&
            document.elementFromPoint(r.x + r.width / 2, r.y + r.height / 2) === status;
          const a = document.activeElement;
          return {visible, position: [scrollY, a.getBoundingClientRect().y, a.href]};
        };
        addEventListener('pagehide', () => { window.first = undefined; });
        addEventListener('pageshow', e => {
          if (!e.isTrusted) return;
          window.persisted = e.persisted;
          window.first = undefined;
          requestAnimationFrame(() => { window.first = window.measure(); });
        });
      });
      const summary = page.locator('.finding-work-summary');
      const ax = async () => {
        const session = await context.newCDPSession(page);
        const { nodes } = await session.send('Accessibility.getFullAXTree');
        await session.detach();
        return nodes.some(n => !n.ignored && n.role.value === 'status') &&
          nodes.some(n => !n.ignored && n.role.value === 'StaticText' && /履歴表示.*再読み込み/.test(n.name.value));
      };
      for (const query of ['', '?cve=CVE-2099-0001']) for (const resume of [false, true]) {
        const url = origin + '/findings/actions' + query;
        const response = await page.goto(url);
        assert.equal(response.headers()['cache-control'], 'no-store');
        assert.match(await summary.innerText(), /条件全体の更新候補 0件/);
        assert.equal(await page.locator('.board-history').count(), 0);
        const link = page.locator('.finding-empty a');
        await page.locator('details.finding-target > summary').first().focus();
        await page.keyboard.press('Tab');
        assert.ok(await link.evaluate(a => a === document.activeElement));
        const before = await page.evaluate(() => window.measure().position);
        await page.keyboard.press('Enter');
        await page.waitForURL(before[2]);
        if (resume) {
          await include.click();
          await exclude.waitFor();
        }
        await page.bringToFront();
        const n = await gets();
        await page.goBack({ waitUntil: cached ? 'commit' : 'load' });
        await page.waitForFunction(() => location.pathname === '/findings/actions' && !!window.first);
        const firstAX = await ax();
        await page.waitForTimeout(150);
        await (await summary.elementHandle()).waitForElementState('stable');
        const stableAX = await ax();
        const [persisted, first, stable, theme] = await page.evaluate(() =>
          [window.persisted, window.first, window.measure(), getComputedStyle(document.body).backgroundColor]);
        const delta = await gets() - n;
        const count = async () => (await summary.innerText()).match(/条件全体の更新候補 (\d+)件/)[1];
        const restored = await count();
        assert.equal(persisted, cached);
        assert.equal(delta, cached ? 0 : 1);
        assert.equal(restored, !cached && resume ? '1' : '0');
        if ([first.visible, stable.visible, firstAX, stableAX].some(v => v !== cached)) failures.push([width, colorScheme, query, resume]);
        if (cached) {
          assert.deepEqual(first.position, before);
          assert.deepEqual(stable.position, before);
          assert.equal(await summary.getByRole('status').innerText(), '履歴表示・再読み込みで最新に');
          await page.keyboard.press('Shift+Tab');
          assert.ok(await page.evaluate(() => document.activeElement.matches('summary')));
          await page.keyboard.press('Tab');
          assert.ok(await link.evaluate(a => a === document.activeElement));
        }
        await page.reload();
        console.log(width, colorScheme, theme, query, resume, persisted, delta, restored, await count(),
          first.visible, stable.visible, firstAX, stableAX, before.slice(0, 2), stable.position.slice(0, 2));
        assert.equal(await count(), resume ? '1' : '0');
        assert.equal(await gets() - n, delta + 1);
        assert.equal(await page.locator('.board-history').count(), 0);
        // Restore the shared server fixture before the next viewport.
        if (resume && !query) {
          await exclude.click();
          await include.waitFor();
        }
      }
      await context.close();
    }
  } finally {
    await browser.close();
  }
}
assert.deepEqual(failures, []);
