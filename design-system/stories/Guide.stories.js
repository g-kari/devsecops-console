import guide from '../../DESIGN.md?raw';
import { expect } from 'storybook/test';
import './guide.css';

export default { id: 'guide', title: 'はじめに/デザインガイド' };

import { links } from './guide-links.js';

function element(tag, text) {
  const el = document.createElement(tag);
  el.textContent = text;
  return el;
}

export const Overview = {
  name: '全体像と使い方',
  render() {
    const root = element('article', '');
    root.className = 'ds-guide';
    root.append(element('p', 'DevSecOps Console  /  Material Design 3'), element('h1', 'デザインガイド'));
    const body = guide.replaceAll('\r\n', '\n').split('\n## ').slice(1);
    for (const [i, part] of body.entries()) {
      const [title, ...paragraphs] = part.trim().split(/\n\n+/);
      const section = element('section', '');
      section.append(element('h2', title));
      for (const paragraph of paragraphs) section.append(element('p', paragraph));
      if (i === 0) section.className = 'ds-intro';
      if (title === '余白と形') {
        const samples = element('div', '');
        samples.className = 'ds-shapes';
        for (const label of ['入力欄', 'カード', '主操作']) samples.append(element('span', label));
        section.append(samples);
      }
      for (const [label, id] of links[title] ?? []) {
        const a = element('a', label + ' →');
        a.href = './?path=/story/' + id;
        a.target = '_top';
        section.append(a);
      }
      root.append(section);
    }
    return root;
  },
  async play({ canvasElement }) {
    const guide = canvasElement.querySelector('.ds-guide');
    const actual = Array.from(guide.querySelectorAll('a'), a => [a.textContent, a.getAttribute('href')]);
    const expected = Object.values(links).flat().map(([label, id]) => [label + ' →', './?path=/story/' + id]);
    await expect(actual).toEqual(expected);
    const edit = Array.from(guide.querySelectorAll('p')).find(p => p.textContent.startsWith('配信元の編集を保存すると'));
    await expect(edit).toHaveTextContent('Tab で同じ行の「名前・URLを編集」に進みます。');
    await expect(edit).toHaveTextContent('2件以上なら、Shift+Tab を1回押して「配信元の検索に戻る」を選び、Enter で検索欄に戻れます。');
    const removal = Array.from(guide.querySelectorAll('p')).find(p => p.textContent.startsWith('配信元の登録を解除すると'));
    await expect(removal).toHaveTextContent('最後の1件を解除した場合は、Tab で追加フォームの「フィード名」に進みます。');
    await expect(guide.scrollWidth).toBeLessThanOrEqual(guide.clientWidth + 1);
  },
};
