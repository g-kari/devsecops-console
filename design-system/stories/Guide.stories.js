import guide from '../../DESIGN.md?raw';
import { expect } from 'storybook/test';
import './guide.css';

export default { id: 'guide', title: 'はじめに/デザインガイド' };

const links = {
  '配色と文字': [['色の役割', 'foundations--palette'], ['文字と余白', 'foundations--typography']],
  '操作と状態': [['ボタン', 'controls--button'], ['入力とキーボード', 'controls--keyboard'], ['状態表示', 'status--badges']],
  '画面の組み立て': [['対応一覧', 'findings--queue'], ['詳細展開', 'findings--columns'], ['設定', 'members--approvers']],
  '確認の手順': [['空の一覧', 'findings--empty'], ['取得できない場合', 'findings--unavailable']],
};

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
    await expect(guide.querySelectorAll('a')).toHaveLength(10);
    await expect(guide.scrollWidth).toBeLessThanOrEqual(guide.clientWidth + 1);
  },
};
