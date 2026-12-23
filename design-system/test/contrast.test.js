import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';

const template = readFileSync(new URL('../../internal/web/templates/layout.html', import.meta.url), 'utf8');
function tokensFor(selector) {
  const body = template.match(selector)?.[1];
  assert.ok(body, 'Missing theme declaration for ' + selector);
  return new Map(Array.from(body.matchAll(/--([\w-]+)\s*:\s*([^;]+);/g), m => [m[1], m[2].trim()]));
}

const light = tokensFor(/:root\s*\{([^}]*)\}/);
const dark = tokensFor(/:root\[data-theme="dark"\]\s*\{([^}]*)\}/);
const autoDark = tokensFor(/@media\s*\(prefers-color-scheme:\s*dark\)\s*\{\s*:root:not\(\[data-theme="light"\]\)\s*\{([^}]*)\}/);

test('system dark and manual dark use identical tokens, with a working light override', () => {
  assert.deepEqual(autoDark, dark);
  assert.notEqual(light.get('md-sys-color-surface'), dark.get('md-sys-color-surface'));
  assert.match(template, /:root\[data-theme="light"\]\s*\{\s*color-scheme:\s*light;/);
});

// Resolve shared semantic aliases against each mode, just as the root cascade does.
function color(name, mode, seen = new Set()) {
  assert.ok(!seen.has(name), 'Circular reference to --' + name);
  seen.add(name);
  const value = (mode === 'dark' && dark.has(name) ? dark : light).get(name);
  assert.ok(value, 'Missing --' + name);
  const alias = value.match(/^var\(--([\w-]+)\)$/);
  if (alias) return color(alias[1], mode, seen);
  assert.match(value, /^#[\da-f]{6}$/i, 'Unsupported color for --' + name);
  return value;
}

// https://www.w3.org/TR/WCAG22/#dfn-relative-luminance
function luminance(rgb) {
  const [r, g, b] = rgb.slice(1).match(/../g).map(hex => {
    const c = parseInt(hex, 16) / 255;
    return c <= 0.04045 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4;
  });
  return 0.2126 * r + 0.7152 * g + 0.0722 * b;
}

function contrast(fg, bg) {
  const a = luminance(fg);
  const b = luminance(bg);
  return (Math.max(a, b) + 0.05) / (Math.min(a, b) + 0.05);
}

test('WCAG extremes and a pair just below the 4.5 threshold', () => {
  assert.equal(contrast('#000000', '#ffffff'), 21);
  assert.equal(contrast('#767676', '#767676'), 1);
  assert.ok(contrast('#ffffff', '#777777') < 4.5);
  assert.ok(contrast('#ffffff', '#767676') >= 4.5);
});

const textPairs = [
  ['md-sys-color-on-secondary-container', 'md-sys-color-secondary-container'],
  ['md-sys-color-on-primary-container', 'md-sys-color-primary-container'],
  ['color-accent', 'color-bg'],
  ['color-accent', 'color-surface'],
  ['color-accent', 'md-sys-color-surface-container'],
  ['color-accent', 'md-sys-color-primary-container'],
  ['color-muted', 'md-sys-color-primary-container'],
  ['color-muted', 'md-sys-color-surface-container'],
  ['color-muted', 'md-sys-color-surface-container'],
  ['color-danger', 'color-surface'],
  ['color-danger', 'md-sys-color-surface-container'],
  ['color-warning', 'color-surface'],
  ['color-text', 'color-bg'],
  ['color-text', 'color-surface'],
  ['color-muted', 'color-bg'],
  ['color-muted', 'color-surface'],
  ['color-link', 'color-bg'],
  ['color-danger', 'color-bg'],
  ['color-warning', 'warning-surface'],
  ['md-sys-color-on-error-container', 'md-sys-color-error-container'],
  ['md-sys-color-on-error', 'color-danger'],
  ['md-sys-color-on-primary', 'md-sys-color-primary'],
  ['md-sys-color-on-primary', 'button-hover'],
  ['sidebar-text', 'sidebar-bg'],
  ['sidebar-active', 'sidebar-hover'],
  ['sidebar-active', 'sidebar-bg'],
  ['color-bg', 'color-text'],
];

const controlPairs = [
  ['color-focus', 'md-sys-color-secondary-container'],
  ['color-focus', 'md-sys-color-primary-container'],
  ['color-control', 'md-sys-color-surface-container'],
  ['color-focus', 'md-sys-color-surface-container'],
  ['color-control', 'color-bg'],
  ['color-control', 'color-surface'],
  ['color-focus', 'color-bg'],
  ['color-focus', 'color-surface'],
  ['sidebar-focus', 'sidebar-bg'],
  ['sidebar-focus', 'sidebar-hover'],
];

for (const mode of ['light', 'dark']) {
  for (const [pairs, minimum] of [[textPairs, 4.5], [controlPairs, 3]]) {
    for (const [foreground, background] of pairs) {
      test(`${mode} --${foreground} on --${background} >= ${minimum}:1`, () => {
        const fg = color(foreground, mode);
        const bg = color(background, mode);
        const ratio = contrast(fg, bg);
        assert.ok(ratio >= minimum, `${fg} on ${bg} is ${ratio}:1`);
      });
    }
  }
}
