// Execute the production directory script with a synthetic DOM, without a browser or network.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { runInNewContext } from 'node:vm';

const html = readFileSync(new URL('../internal/web/templates/settings.html', import.meta.url), 'utf8');
const script = html.match(/<script\b[^>]*\bid="settings-directory-js"[^>]*>([\s\S]*?)<\/script>/)?.[1];
assert(script);
assert.match(html, /<details class="finding-context" \{\{if not \.Config\.Targets\}\}open\{\{end\}\}>\s*<summary id="first-run-checklist">/);

function syntheticPage({ hash = '', configured = true, narrow = false, hasChecklist = true } = {}) {
  let active = null;
  const make = (id = '') => {
    const handlers = new Map(), attributes = new Map(), nodes = new Map(), lists = new Map();
    return {
      id, textContent: id, hidden: false, value: '', dataset: {}, children: [], classList: { add() {} },
      bind(selector, node) { nodes.set(selector, node); },
      bindAll(selector, values) { lists.set(selector, values); },
      querySelector(selector) { return nodes.get(selector) ?? null; },
      querySelectorAll(selector) { return lists.get(selector) ?? []; },
      addEventListener(type, fn) { handlers.set(type, fn); },
      fire(type, event = {}) { handlers.get(type)?.(event); },
      getAttribute(key) { return attributes.get(key) ?? null; },
      setAttribute(key, value) { attributes.set(key, value); },
      removeAttribute(key) { attributes.delete(key); },
      focus(options) { active = this; this.focusOptions = options; },
      scrollIntoView(options) { this.scrollOptions = options; },
    };
  };
  const root = make(), workspace = make(), directory = make(), field = make(), toggle = make();
  const search = make(), status = make(), groups = make(), content = make('settings-all');
  const general = make(), monitor = make('monitor-targets'), slack = make('slack-settings'), save = make('settings-save');
  const details = make(); details.open = !configured;
  const summary = make('first-run-checklist'); summary.parentElement = details;
  const links = [monitor, slack].map(panel => {
    const link = make(panel.id); link.setAttribute('href', '#' + panel.id); return link;
  });
  root.bind('.settings-workspace', workspace);
  if (hasChecklist) root.bind('#first-run-checklist', summary);
  workspace.bind('.settings-directory', directory); workspace.bind('.settings-content', content);
  for (const [selector, node] of Object.entries({'#settings-search': field, button: toggle, '[role="status"]': status, '#settings-links': groups, '.settings-search': search})) directory.bind(selector, node);
  groups.bindAll('a', links);
  content.bind('.settings-general', general); content.bind('#settings-save', save);
  content.bindAll(':scope > .card, .settings-general > .card', [monitor, slack]);
  general.contains = target => target === slack || target === save;
  const media = make(); media.matches = narrow;
  const view = make(); view.location = { hash }; view.matchMedia = () => media;
  runInNewContext(script, { document: root, window: view }, { timeout: 1000 });
  return {
    view, summary, details, monitor, slack, links, general, directory, field,
    get active() { return active; },
    navigate(hash) { view.location.hash = hash; view.fire('hashchange'); },
    submitted() {
      const data = new Map();
      general.fire('formdata', { formData: data });
      return data.get('settings_section');
    },
  };
}

for (const configured of [true, false]) {
  test(`initial checklist fragment, configured=${configured}`, () => {
    const p = syntheticPage({ hash: '#first-run-checklist', configured, narrow: !configured });
    assert.equal(p.details.open, true);
    assert.equal(p.active, p.summary);
    assert.equal(p.summary.focusOptions.preventScroll, true);
    assert.equal(p.summary.scrollOptions.block, configured ? 'nearest' : 'start');
    assert.equal(p.links[0].getAttribute('aria-current'), 'location');
    assert.equal(p.monitor.hidden, false);
    assert.equal(p.slack.hidden, true);
  });
}

test('same-page checklist fragment preserves selected settings panel, search and save section', () => {
  const p = syntheticPage({ hash: '#slack-settings' });
  assert.equal(p.submitted(), 'slack-settings');
  p.field.value = 'unsaved query';
  p.navigate('#first-run-checklist');
  assert.equal(p.details.open, true);
  assert.equal(p.active, p.summary);
  assert.equal(p.monitor.hidden, true);
  assert.equal(p.slack.hidden, false);
  assert.equal(p.links[1].getAttribute('aria-current'), 'location');
  assert.equal(p.submitted(), 'slack-settings');
  assert.equal(p.field.value, 'unsaved query');
  p.navigate('#monitor-targets');
  assert.equal(p.active, p.monitor);
  assert.equal(p.links[0].getAttribute('aria-current'), 'location');
});

test('keyboard path starts with native summary focus and existing directory Escape remains available', () => {
  const p = syntheticPage({ hash: '#first-run-checklist' });
  assert.equal(p.active, p.summary);
  let prevented = false;
  // Summary keeps native keyboard behavior; settings-directory keyboard handler
  // is scoped to the directory, never to the checklist outside it.
  p.summary.fire('keydown', { key: 'Enter', preventDefault() { prevented = true; } });
  assert.equal(prevented, false);
  p.directory.fire('keydown', { key: 'Escape', preventDefault() { prevented = true; } });
  assert.equal(prevented, true);
  assert.equal(p.active, p.field);
});

test('existing fixture without checklist and normal settings navigation remain valid', () => {
  const p = syntheticPage({ hash: '#slack-settings', hasChecklist: false });
  assert.equal(p.active, p.slack);
  p.navigate('#monitor-targets');
  assert.equal(p.active, p.monitor);
});
