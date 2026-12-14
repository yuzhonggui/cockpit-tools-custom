import assert from 'node:assert/strict';
import test from 'node:test';
import {
  CODEX_TOP_LAYOUT_TABS, createDefaultCodexTopLayout, moveCodexTopLayoutTab,
  normalizeCodexTopLayout,
} from './codexTopLayoutPreferences';

test('credentials are a default visible Codex tab and existing layouts keep their relative order', () => {
  const defaults = createDefaultCodexTopLayout();
  assert.equal(defaults.order[1], 'credentials');
  assert.equal(defaults.placement.credentials, 'top');
  const old = CODEX_TOP_LAYOUT_TABS.filter((tab) => tab !== 'credentials').reverse();
  const migrated = normalizeCodexTopLayout({ order: old });
  assert.deepEqual(migrated.order.filter((tab) => tab !== 'credentials'), old);
  assert.equal(migrated.placement.credentials, 'top');
  const moved = moveCodexTopLayoutTab(migrated, 1, migrated.order.length - 1);
  assert.equal(normalizeCodexTopLayout(moved).placement.credentials, 'more');
});
