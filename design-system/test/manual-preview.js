import assert from 'node:assert/strict';
import { chromium } from 'playwright';
import { checkRssDrafts } from './rss-drafts.js';
import { preview } from 'vite';

const server = await preview({
  configFile: false,
  build: { outDir: 'storybook-static' },
  preview: { host: '127.0.0.1', port: 0, open: false },
});
try {
  const browser = await chromium.launch({ executablePath: process.env.CHROME_PATH });
  try {
    const page = await browser.newPage();
    page.setDefaultTimeout(10000);
    await page.addInitScript(() => {
      window.previewEvents = [];
      for (const type of ['click', 'keydown', 'input', 'change', 'focusin']) {
        document.addEventListener(type, event => {
          if (event.target.closest?.('#storybook-root')) window.previewEvents.push(type);
        }, true);
      }
    });
    for (const id of ['controls--keyboard', 'findings--queue', 'findings--columns',
      'findings--deployment-entry', 'findings--deployment-links', 'members--approvers', 'members--directory', 'members--rss-drafts']) {
      const url = new URL('iframe.html?id=' + id + '&viewMode=story', server.resolvedUrls.local[0]);
      for (const automated of [false, true]) {
        if (automated) url.searchParams.set('runInteractions', '1');
        await page.goto(url.href);
        await page.locator('[data-interaction-ready="' + id + '"]').waitFor();
        const events = await page.evaluate(() => window.previewEvents);
        if (automated) assert.ok(events.length > 0, id);
        else assert.deepEqual(events, [], id);
      }
    }
    const session = await page.context().newCDPSession(page);
    async function checkHeading(suffix) {
      const expected = '環境と配備情報' + suffix;
      const heading = page.locator('#heading-deployment');
      assert.ok(await heading.evaluate(node => node === document.activeElement));
      assert.equal((await heading.innerText()).replace(/\s+/g, ' '), expected);
      const { nodes } = await session.send('Accessibility.getFullAXTree');
      const focused = nodes.filter(node => node.role.value === 'heading' &&
        node.properties?.some(p => p.name === 'focused' && p.value.value));
      assert.deepEqual(focused.map(node => node.name.value), [expected]);
    }
    for (const width of [320, 390, 768, 1440]) {
      await page.setViewportSize({ width, height: 720 });
      for (const theme of ['light', 'dark']) {
        await checkRssDrafts(page, server.resolvedUrls.local[0], theme, checkShortcutFocus);
        const queue = new URL('iframe.html?id=findings--queue&viewMode=story', server.resolvedUrls.local[0]);
        queue.searchParams.set('globals', 'theme:' + theme);
        await page.goto(queue.href);
        await page.locator('[data-interaction-ready="findings--queue"]').waitFor();
        assert.equal(await page.locator('html').getAttribute('data-theme'), theme);
        const shortcuts = page.locator('.finding-list-header a');
        assert.deepEqual(await shortcuts.allTextContents(), ['修正候補', '保存検索', '検出中のみ']);
        async function checkShortcutFocus(link) {
          await page.waitForFunction(node => {
            const box = node.getBoundingClientRect();
            const style = getComputedStyle(node);
            const ring = parseFloat(style.outlineWidth) + parseFloat(style.outlineOffset);
            const text = document.createRange();
            text.selectNodeContents(node);
            const end = text.getBoundingClientRect();
            return node.matches(':focus-visible') && style.outlineStyle !== 'none' && ring > 0 &&
              box.left >= ring && box.right + ring <= innerWidth &&
              box.top >= ring && box.bottom + ring <= innerHeight &&
              end.left >= box.left && end.right <= box.right && end.top >= box.top && end.bottom <= box.bottom;
          }, await link.elementHandle());
        }
        await page.locator('.finding-more-filters summary').focus();
        for (const [step, index] of [0, 1, 2, 1, 0].entries()) {
          await page.keyboard.press(step < 3 ? 'Tab' : 'Shift+Tab');
          const link = shortcuts.nth(index);
          await checkShortcutFocus(link);
          if (step < 2) {
            await page.keyboard.press('Enter');
            assert.equal(await page.locator('.fc-destination .fc-meta').innerText(),
              (await link.getAttribute('href')).slice(1));
            await page.getByRole('link', { name: '対応一覧へ戻る' }).click();
            assert.ok(await link.evaluate(node => node === document.activeElement));
          } else if (index === 2) {
            await page.keyboard.press('Enter');
            assert.equal(await link.innerText(), '全状態を表示');
            await checkShortcutFocus(link);
            await page.keyboard.press('Enter');
            assert.equal(await link.innerText(), '検出中のみ');
            await checkShortcutFocus(link);
          }
        }
        assert.equal(page.url(), queue.href);
        assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
        const url = new URL('iframe.html?id=findings--deployment-links&viewMode=story', server.resolvedUrls.local[0]);
        url.searchParams.set('globals', 'theme:' + theme);
        await page.goto(url.href);
        await page.locator('[data-interaction-ready="findings--deployment-links"]').waitFor();
        assert.equal(await page.locator('html').getAttribute('data-theme'), theme);
        const links = page.locator('.deployment-edit');
        assert.equal(await links.count(), 12);
        for (const [i, link] of (await links.all()).entries()) {
          const label = ['＋ 環境を入力', '配備情報を入力', '編集・追加'][Math.floor(i / 4)];
          assert.equal(await link.locator('.deployment-label').innerText(), label);
          assert.ok(await link.locator('.assistive').evaluateAll(nodes =>
            nodes.every(node => node.getBoundingClientRect().width <= 1)));
          const article = page.getByRole('article').nth(i);
          const asset = ['demo/worker', 'demo/worker', 'demo/legacy', i === 11 ? 'other/checkout' : 'demo/checkout'][i % 4];
          const assetSuffix = [' 種別 filesystem', ' 種別 container_image', '', ''][i % 4];
          const suffix = i % 4 === 3 ? ' アラート ' + (i === 7 ? 42 : 41) : assetSuffix;
          const name = label.replace('＋ ', '') + ' ' + asset + ' quartz CVE-2099-0001' + suffix;
          assert.equal(await article.getByRole('link', { name, exact: true }).count(), 1);
          await article.getByRole('link', { name: asset + assetSuffix, exact: true }).focus();
          await page.keyboard.press('Tab');
          const context = [width, theme, i].join(' ');
          assert.ok(await link.evaluate(node => node.matches(':focus-visible')), context);
          // Focus changes synchronously, but Chrome may still be scrolling the page.
          await page.waitForFunction(node => {
            const box = node.getBoundingClientRect();
            return node.matches(':focus-visible') && box.left >= 0 && box.right <= innerWidth &&
              box.top >= 0 && box.bottom <= innerHeight;
          }, await link.elementHandle());

          const { nodes } = await session.send('Accessibility.getFullAXTree');
          const focusedLinks = nodes.filter(node => node.role.value === 'link' &&
            node.properties?.some(p => p.name === 'focused' && p.value.value));
          assert.deepEqual(focusedLinks.map(node => node.name.value.replace(/\s+/g, ' ')), [name]);
          await page.keyboard.press('Enter');
          await checkHeading(suffix);
          if (i % 4 === 3) assert.equal(await page.locator('.fc-deployment .fc-meta').innerText(), asset + ' · dependabot');
          await page.keyboard.press('Tab');
          const environment = page.getByLabel('環境名（必須）');
          assert.ok(await environment.evaluate(node => node === document.activeElement), context);
          const version = page.getByLabel('配備版（任意）');
          const [input, expected] = [
            [' 　版  1　候補　 ', '版  1　候補'],
            ['　 ', ''],
            ['版'.repeat(129), '版'.repeat(128)],
            [' ' + '版'.repeat(126) + '　', '版'.repeat(126)],
          ][i % 4];
          if (i === 0) {
            await environment.fill(' 　');
            await page.getByRole('button', { name: '保存して戻る' }).click();
            assert.ok(await environment.evaluate(node => node.validity.patternMismatch));
          }
          const value = i === 0 ? '環'.repeat(64) : '検証用' + i;
          await environment.fill(i === 0 ? value + '超' : '　' + value + ' ');
          await version.fill(input);
          assert.equal(await version.inputValue(), input.slice(0, 128), context);
          await page.getByRole('button', { name: '保存して戻る' }).click();
          assert.equal(await article.locator('.deployment-manual').textContent(),
            value + (expected ? ' · ' + expected : '') + '（手入力）', context);
          assert.ok(await link.evaluate(node => node === document.activeElement), context);
          assert.equal(await link.locator('.deployment-label').innerText(), '編集・追加');
          const editName = '編集・追加 ' + asset + ' quartz CVE-2099-0001' + suffix;
          assert.equal(await article.getByRole('link', { name: editName, exact: true }).count(), 1);
          if (i % 4 === 3) assert.equal(await page.getByRole('link', { name: editName, exact: true }).count(), 1);
          await page.keyboard.press('Enter');
          await checkHeading(suffix);
          assert.equal(await environment.inputValue(), value);
          assert.equal(await version.inputValue(), expected, context);
          await environment.fill('入力中');
          await page.keyboard.press('Tab');
          await page.keyboard.press('Shift+Tab');
          assert.equal(await environment.inputValue(), '入力中');
          assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), context);
          await page.getByRole('link', { name: '対応一覧へ戻る' }).click();
          assert.ok(await link.evaluate(node => node === document.activeElement), context);
        }
      }
    }
    console.log('Verified manual previews and explicit interactions for eight stories');
  } finally {
    await browser.close();
  }
} finally {
  await server.close();
}
