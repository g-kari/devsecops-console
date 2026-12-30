import assert from 'node:assert/strict';

// Installed in the page before application scripts. Keep the original DOM
// reference so a different link with the same URL cannot satisfy the check.
export function installSnapshotProbe({ selector, delay }) {
  window.armSnapshot = link => {
    const position = () => {
      const { x, y } = link.getBoundingClientRect();
      return [scrollX, scrollY, x, y];
    };
    const before = position();
    window.snapshotFrames = [];
    addEventListener('pageshow', event => {
      if (!event.isTrusted || !event.persisted) return;
      const measure = () => {
        const row = link.closest('article');
        const label = row.querySelector(selector);
        const active = document.activeElement === link;
        const frame = { active, before, after: position(), text: label?.innerText };
        window.snapshotFrames.push(frame);
        if (!label || !label.checkVisibility({ opacityProperty: true, visibilityProperty: true })) return;
        const box = label.getBoundingClientRect();
        const inside = r => r.width > 0 && r.height > 0 && r.left >= 0 && r.top >= 0 &&
          r.right <= innerWidth && r.bottom <= innerHeight;
        const clear = (x, y) => label.contains(document.elementFromPoint(x, y));
        const range = document.createRange();
        range.selectNodeContents(label);
        const lines = Array.from(range.getClientRects());
        // A visible container can still have clipped or covered text.
        frame.visible = inside(box) && lines.length > 0 && lines.every(r => {
          if (!inside(r)) return false;
          for (let x = r.left + 0.5; x < r.right; x++) {
            if (![r.top + 1, r.bottom - 1, r.top + r.height / 2].every(y => clear(x, y))) return false;
          }
          return true;
        });
        frame.clear = [box.left + 1, box.right - 1, box.left + box.width / 2]
          .every(x => clear(x, box.top + box.height / 2)) &&
          Array.from(row.querySelectorAll('a')).every(a => {
            const r = a.getBoundingClientRect();
            return r.right <= box.left || r.left >= box.right || r.bottom <= box.top || r.top >= box.bottom;
          });
      };
      requestAnimationFrame(measure);
      setTimeout(measure, delay);
    }, { once: true });
  };
}

export async function checkSnapshot(page, text) {
  await page.waitForFunction(() => window.snapshotFrames?.length === 2);
  const frames = await page.evaluate(() => window.snapshotFrames);
  for (const frame of frames) {
    assert.equal(frame.text, text);
    assert.ok(frame.active && frame.visible && frame.clear, JSON.stringify(frame));
    assert.deepEqual(frame.after, frame.before);
  }
}
