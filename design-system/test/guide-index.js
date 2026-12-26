import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { links } from '../stories/guide-links.js';

const { entries } = JSON.parse(readFileSync(new URL('../storybook-static/index.json', import.meta.url)));
const headings = readFileSync(new URL('../../DESIGN.md', import.meta.url), 'utf8')
  .split(/\r?\n/).filter(line => line.startsWith('## ')).map(line => line.slice(3));
const stories = Object.values(entries).filter(entry => entry.type === 'story').map(entry => entry.id);
assert.equal(stories.shift(), 'guide--overview', 'Open the guide first');
const targets = [];
for (const [heading, examples] of Object.entries(links)) {
  assert.equal(headings.filter(title => title === heading).length, 1, 'Missing or duplicate guide section: ' + heading);
  for (const [label, id] of examples) {
    assert.ok(label.trim(), 'Missing link label for ' + id);
    assert.equal(entries[id]?.type, 'story', 'Broken guide link: ' + id);
    targets.push(id);
  }
}
assert.deepEqual(targets.sort(), stories.sort(), 'Link each published story exactly once from the guide');
console.log('Verified ' + targets.length + ' guide links against the Storybook build');
