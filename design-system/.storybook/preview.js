import layout from '../../internal/web/templates/layout.html?raw';

// Use the same styles as the Go console without instantiating the application.
const css = layout.match(/<style>([\s\S]*?)<\/style>/)?.[1];
if (!css) throw new Error('layout.html に共通スタイルがありません。');

const styles = document.getElementById('console-styles') ?? document.createElement('style');
styles.id = 'console-styles';
styles.textContent = css + `
  /* The canvas has no fixed sidebar. Keep the app's responsive gutters. */
  .findings-console main#main-content.container { margin-inline: auto; }
`;
document.head.append(styles);
document.documentElement.lang = 'ja-JP';

function consolePreview(Story, { globals }) {
  const html = document.documentElement;
  if (globals.theme === 'light' || globals.theme === 'dark') {
    html.dataset.theme = globals.theme;
  } else {
    html.removeAttribute('data-theme');
  }
  document.body.classList.add('findings-console', 'legacy-console');
  html.dataset.size = globals.size === 'large' ? 'large' : 'normal';
  html.dataset.density = globals.density === 'compact' ? 'compact' : 'normal';
  const content = Story();
  const main = document.createElement('main');
  main.className = 'container';
  main.id = 'main-content';
  if (typeof content === 'string') main.innerHTML = content;
  else main.append(content);
  return main;
}

function viewport(name, type, width, height) {
  return { name, type, styles: { width: `${width}px`, height: `${height}px` } };
}

/** @type {import('@storybook/html-vite').Preview} */
export default {
  decorators: [consolePreview],
  globalTypes: {
    size: { toolbar: { icon: 'paragraph', dynamicTitle: true, items: [
      { value: 'normal', title: '標準文字' }, { value: 'large', title: '大きな文字' },
    ] } },
    density: { toolbar: { icon: 'list', dynamicTitle: true, items: [
      { value: 'normal', title: '標準の余白' }, { value: 'compact', title: 'コンパクト' },
    ] } },
    theme: {
      description: 'コンソールの配色',
      toolbar: {
        icon: 'contrast',
        dynamicTitle: true,
        items: [
          { value: 'system', title: '端末に合わせる' },
          { value: 'light', title: 'ライト' },
          { value: 'dark', title: 'ダーク' },
        ],
      },
    },
  },
  initialGlobals: { theme: 'system', size: 'normal', density: 'normal' },
  parameters: {
    layout: 'fullscreen',
    backgrounds: { disable: true },
    a11y: { context: '#main-content', test: 'error' },
    options: { storySort: { order: ['はじめに', '基礎', '部品', '画面例'] } },
    viewport: {
      options: {
        narrow: viewport('スマホ 320px', 'mobile', 320, 640),
        mobile: viewport('スマホ 390px', 'mobile', 390, 844),
        tablet: viewport('タブレット 768px', 'tablet', 768, 1024),
        desktop: viewport('PC 1440px', 'desktop', 1440, 900),
      },
    },
  },
};
