import assert from 'node:assert/strict';
import { chromium } from 'playwright';
import { installSnapshotProbe, checkSnapshot } from './snapshot-notice.mjs';

const representative = process.env.DEVSECOPS_SNAPSHOT_CI === '1';
const themes = representative ? ['dark'] : ['dark', 'light'];
const filters = representative ? ['&cve=CVE-2099-0001'] : ['', '&cve=CVE-2099-0001'];
const indices = representative ? [9] : [4, 9];
const origin = process.argv[2];
const gets = () => fetch(origin + '/gets').then(r => r.json());
for (const cached of representative ? [true] : [true, false]) {
  const browser = await chromium.launch({
    executablePath: process.env.CHROME_PATH,
    channel: 'chromium',
    args: ['--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1'],
    ignoreDefaultArgs: cached ? ['--disable-back-forward-cache'] : [],
  });
  try {
    const failures = [];
    for (const width of [320, 1440]) for (const colorScheme of themes) {
      const context = await browser.newContext({ viewport: { width, height: 800 }, colorScheme });
      await context.route('**/*', route => new URL(route.request().url()).origin === origin ? route.continue() : route.abort());
      const page = await context.newPage();
      const settings = await context.newPage();
      page.setDefaultTimeout(10000);
      settings.setDefaultTimeout(10000);
      await page.addInitScript(installSnapshotProbe, { selector: '.finding-jumps a:first-child + .board-history', delay: 150 });
      await page.addInitScript(() => {
        window.noticeVisible = () => {
          const notice = document.querySelector('.board-history:not([hidden])');
          if (!notice || !notice.innerText.includes('再読み込み')) return false;
          const { left, right, top, bottom } = notice.getBoundingClientRect();
          const links = notice.closest('nav')?.querySelectorAll('a');
          if (!links || !Array.from(links).every(a => {
            const r = a.getBoundingClientRect();
            return r.right <= left || r.left >= right || r.bottom <= top || r.top >= bottom;
          })) return false;
          return top >= 0 && bottom <= innerHeight && left >= 0 && right <= innerWidth &&
            document.elementFromPoint((left + right) / 2, (top + bottom) / 2) === notice;
        };
        addEventListener('pageshow', e => {
          if (!e.isTrusted) return;
          if (e.persisted && window.manual) document.querySelector('article:last-of-type summary').focus({ preventScroll: true });
          window.cached = e.persisted;
          window.first = undefined;
          requestAnimationFrame(() => {
            window.first = window.noticeVisible();
          });
        });
      });
      await settings.goto(origin + '/settings#observed-repos', { waitUntil: 'domcontentloaded' });
      for (const cve of filters) for (const i of indices) {
        const url = origin + '/findings/actions?source=dependabot&limit=10' + cve;
        await page.goto(url);
        const rows = page.locator('article.finding-target');
        const row = rows.nth(i);
        const owners = await rows.locator('h3 a').allInnerTexts();
        const name = await row.locator('h3 a').innerText();
        const source = await row.locator('.finding-facts').textContent();
        const link = row.locator('.finding-jumps a').first();
        const href = await link.evaluate(a => a.href);
        const summary = page.locator('.finding-work-summary strong');
        assert.equal(await summary.innerText(), '条件全体の更新候補 10件');
        assert.equal(await page.evaluate(() => window.noticeVisible()), false);
        // Inactive tabs throttle animation frames. Keep the real Tab scroll
        // in the foreground and wait for it to reach the link before testing
        // stability (two stationary frames can also precede the scroll).
        await page.bringToFront();
        await row.locator('summary').focus();
        await page.keyboard.press('Tab');
        const target = await link.elementHandle();
        // Keep the predicate synchronous: Playwright treats a Promise as
        // truthy even when it resolves to false. State stays in this page.
        const motion = await target.evaluateHandle(link => ({ link, still: 0 }));
        await page.waitForFunction(state => {
          const a = state.link;
          const r = a.getBoundingClientRect();
          const visible = document.activeElement === a && r.top >= 0 && r.bottom <= innerHeight &&
            r.left >= 0 && r.right <= innerWidth &&
            a.contains(document.elementFromPoint(r.x + r.width / 2, r.y + r.height / 2));
          if (!visible) {
            state.previous = undefined;
            state.still = 0;
            return false;
          }
          const position = [scrollX, scrollY, r.x, r.y];
          const unchanged = position.every((v, i) => v === state.previous?.[i]);
          state.previous = position;
          state.still = unchanged ? state.still + 1 : 0;
          return state.still >= 4;
        }, motion, { polling: 'raf' });
        await motion.dispose();
        await target.waitForElementState('stable');
        const before = await target.evaluate((a, cached) => {
          const r = a.getBoundingClientRect();
          if (document.activeElement !== a || r.top < 0 || r.bottom > innerHeight ||
              r.left < 0 || r.right > innerWidth ||
              !a.contains(document.elementFromPoint(r.x + r.width / 2, r.y + r.height / 2))) {
            throw new Error('Expected the focused detail link in view before departure');
          }
          if (cached) window.armSnapshot(a);
          return [scrollY, r.y];
        }, cached);
        await page.keyboard.press('Enter');
        await page.waitForURL(href);
        const button = action => settings.getByRole('button', { name: name + action, exact: true });
        await settings.bringToFront();
        await button(' を対象外にする').click();
        await button(' の監視を再開').waitFor();
        await page.bringToFront();
        const n = await gets();
        await page.goBack({ waitUntil: cached ? 'commit' : 'load' });
        await page.waitForFunction(() => window.first !== undefined);
        await page.waitForTimeout(150);
        await (await page.locator('.finding-work-summary').elementHandle()).waitForElementState('stable');
        const after = await page.evaluate(() => [scrollY, document.activeElement.getBoundingClientRect().y, window.cached, window.first, document.activeElement.href]);
        console.log(width, colorScheme, cve, i, name, before, after, await gets() - n, await summary.innerText());
        assert.equal(after[2], cached);
        assert.equal(await gets() - n, cached ? 0 : 1);
        if (cached) {
          assert.ok(n > 0);
          await checkSnapshot(page, '履歴表示・再読み込みで最新に');
          assert.deepEqual(after.slice(0, 2), before);
          assert.equal(await summary.innerText(), '条件全体の更新候補 10件');
          if (!after[3] || !await page.evaluate(() => window.noticeVisible())) failures.push([width, colorScheme, cve, i]);
          assert.equal(after[4], href);
          assert.equal(await row.locator('.finding-facts').textContent(), source);
          await page.evaluate(() => { window.manual = true; });
          await page.keyboard.press('Enter');
          await page.waitForURL(href);
          assert.match(await page.locator('main').innerText(), /監視対象外の保存履歴/);
          await page.goBack({ waitUntil: 'commit' });
          await page.waitForFunction(() => window.first !== undefined);
          assert.ok(await page.evaluate(() => window.cached && window.first && document.activeElement.matches('summary')));
          assert.equal(await gets(), n);
          await page.reload();
        } else {
          assert.equal(after[4], undefined);
          assert.equal(after[3], false);
        }
        assert.equal(await summary.innerText(), '条件全体の更新候補 9件');
        assert.equal(await rows.count(), 9);
        assert.equal(await page.locator('.board-history').count(), 0);
        assert.deepEqual(await rows.locator('h3 a').allInnerTexts(), owners.filter(owner => owner !== name));
        await settings.bringToFront();
        await button(' の監視を再開').click();
        await button(' を対象外にする').waitFor();
        await page.reload();
        assert.equal(await summary.innerText(), '条件全体の更新候補 10件');
        assert.equal(await row.locator('.finding-facts').textContent(), source);
        if (cached) console.log('BFCache board', width, i + 1);
      }
      await context.close();
    }
    assert.deepEqual(failures, []);
  } finally {
    await browser.close();
  }
}
