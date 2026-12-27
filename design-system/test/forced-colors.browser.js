import { afterEach, expect, test } from 'vitest';
import preview from '../.storybook/preview.js';
import { Queue } from '../stories/Findings.stories.js';
import { Palette, Typography } from '../stories/Foundations.stories.js';
import { Overview } from '../stories/Guide.stories.js';

const [decorate] = preview.decorators;
afterEach(() => document.querySelector('#main-content')?.remove());

for (const theme of ['light', 'dark']) {
  test(`${theme}: only the selected finding link gets the system outline`, () => {
    expect(matchMedia('(forced-colors: active)').matches).toBe(true);
    const main = decorate(() => Queue.render(Queue.args), { globals: { theme } });
    document.body.append(main);
    const queue = main.querySelector('.fc-queue');
    const link = queue.querySelector('.finding-item-main a');
    link.click();
    expect(queue.querySelector('[aria-current="true"]')).toBe(link);
    expect(getComputedStyle(link).outlineStyle).toBe('solid');
    expect(getComputedStyle(link).outlineWidth).toBe('2px');
    expect(getComputedStyle(link.closest('article')).outlineStyle).toBe('none');
    main.querySelector('.fc-decision .fc-tools a').click();
    expect(queue.querySelector('[aria-current]')).toBeNull();
    expect(document.activeElement).toBe(link);
  });

  test(`${theme}: guide shapes retain distinct outlines in system colors`, () => {
    expect(matchMedia('(forced-colors: active)').matches).toBe(true);
    const main = decorate(Overview.render, { globals: { theme } });
    document.body.append(main);
    const shapes = [...main.querySelectorAll('.ds-shapes span')];
    expect(shapes).toHaveLength(3);
    const styles = shapes.map(shape => getComputedStyle(shape));
    expect(new Set(styles.map(style => style.borderTopLeftRadius)).size).toBe(3);
    for (const style of styles) {
      expect(style.forcedColorAdjust).toBe('auto');
      expect(style.borderTopStyle).toBe('solid');
      expect(parseFloat(style.borderTopWidth)).toBeGreaterThan(0);
      expect(style.borderTopColor).toBe(style.color);
      expect(style.borderTopColor).not.toBe(style.backgroundColor);
    }
  });

  test(`${theme}: preserve swatch colors and system text`, () => {
    expect(matchMedia('(forced-colors: active)').matches).toBe(true);
    const main = decorate(Palette.render, { globals: { theme } });
    document.body.append(main);
    const samples = [...main.querySelectorAll('.ds-specimens i')];
    expect(samples).toHaveLength(11);
    for (const sample of samples) {
      const label = sample.nextElementSibling;
      expect(getComputedStyle(label).forcedColorAdjust).toBe('auto');
      const reference = document.createElement('i');
      reference.style.forcedColorAdjust = 'none';
      reference.style.backgroundColor = 'var(' + label.querySelector('code').textContent + ')';
      main.append(reference);
      expect(getComputedStyle(reference).backgroundColor).not.toBe('rgba(0, 0, 0, 0)');
      expect(getComputedStyle(sample).backgroundColor).toBe(getComputedStyle(reference).backgroundColor);
    }
  });

  test(`${theme}: spacing bars use the visible text color`, () => {
    expect(matchMedia('(forced-colors: active)').matches).toBe(true);
    const main = decorate(Typography.render, { globals: { theme } });
    document.body.append(main);
    const bars = [...main.querySelectorAll('.ds-space i')];
    expect(bars).toHaveLength(6);
    const corners = main.querySelectorAll('.ds-corners i');
    expect(corners).toHaveLength(4);
    for (const corner of corners) {
      const style = getComputedStyle(corner);
      expect(style.borderTopStyle).toBe('solid');
      expect(style.borderTopColor).not.toBe(style.backgroundColor);
    }
    for (const bar of bars) {
      expect(getComputedStyle(bar).backgroundColor).toBe(getComputedStyle(bar.parentElement).color);
    }
  });
}
