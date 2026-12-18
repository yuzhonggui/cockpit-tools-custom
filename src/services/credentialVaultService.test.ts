import assert from 'node:assert/strict';
import { test, type TestContext } from 'node:test';
import { emit } from '@tauri-apps/api/event';
import { clearMocks, mockIPC } from '@tauri-apps/api/mocks';
import { credentialVaultService as service, subscribeReloginState } from './credentialVaultService';
import type { ReloginDaemonSnapshot } from '../types/credentialVault';

function setup(t: TestContext, callback: Parameters<typeof mockIPC>[0]) {
  Object.defineProperty(globalThis, 'window', {
    configurable: true, value: Object.assign(new EventTarget(), { crypto: globalThis.crypto }),
  });
  mockIPC(callback, { shouldMockEvents: true });
  t.after(() => {
    clearMocks();
    Reflect.deleteProperty(globalThis, 'window');
  });
}

test('all vault and queue calls use the Rust command names and camelCase arguments', async (t) => {
  const calls: unknown[] = [];
  setup(t, (command, args) => { calls.push([command, args]); });
  const input = { platform: 'codex', email: 'test@example.com', totpSecret: 'MY' };
  await service.list('codex', 'test');
  await service.upsert(input);
  await service.batchImport('codex', 'test@example.com----sample');
  await service.delete(['id']);
  await service.syncFromMfa('codex');
  await service.getTotpCode('id');
  await service.copySecret('id', 'password');
  await service.exportCredentials({ ids: ['id'] });
  await service.exportCredentials({ platform: 'codex', query: 'alice' });
  await service.checkAccountStatus(['id']);
  await service.moveToGroup(['id'], 'Work');
  await service.getSmsBowerSettings();
  await service.getSmsBowerOptions();
  await service.setSmsBowerSettings({ enabled: true, baseUrl: 'https://smsbower.app', service: 'dr', country: '法国', maxPrice: 0.37, clearApiKey: true });
  await service.getQueueState();
  await service.setDaemonEnabled(false);
  await service.scanNow();
  await service.triggerNow(['id']);
  await service.triggerLogoutThenRelogin('id');
  await service.confirmLogoutComplete();
  await service.removeItem('item');
  await service.focusWindow();
  await service.cancelActive();
  await service.flushWritebacks();
  assert.deepEqual(calls, [
    ['credential_vault_list', { platform: 'codex', query: 'test' }],
    ['credential_vault_upsert', { input }],
    ['credential_vault_batch_import', { platform: 'codex', rawText: 'test@example.com----sample' }],
    ['credential_vault_delete', { ids: ['id'] }],
    ['credential_vault_sync_from_mfa', { platform: 'codex' }],
    ['credential_vault_get_totp_code', { id: 'id' }],
    ['credential_vault_copy_secret', { id: 'id', field: 'password' }],
    ['credential_vault_export_credentials', { ids: ['id'] }],
    ['credential_vault_export_credentials', { platform: 'codex', query: 'alice' }],
    ['credential_vault_check_account_status', { ids: ['id'] }],
    ['credential_vault_move_to_group', { ids: ['id'], groupName: 'Work' }],
    ['credential_vault_get_smsbower', {}],
    ['credential_vault_get_smsbower_options', {}],
    ['credential_vault_set_smsbower', { enabled: true, baseUrl: 'https://smsbower.app', service: 'dr', country: '法国', maxPrice: 0.37, clearApiKey: true }],
    ['relogin_queue_get_state', {}],
    ['relogin_queue_set_daemon_enabled', { enabled: false }],
    ['relogin_queue_scan_now', {}],
    ['relogin_queue_trigger_now', { credentialIds: ['id'] }],
    ['relogin_queue_trigger_logout_then_relogin', { credentialId: 'id' }],
    ['relogin_queue_confirm_logout_complete', {}],
    ['relogin_queue_remove_item', { itemId: 'item' }],
    ['relogin_queue_focus_window', {}],
    ['relogin_queue_cancel_active', {}],
    ['relogin_queue_flush_writebacks', {}],
  ]);
});

test('re-login events forward payloads and unsubscribe cleanly', async (t) => {
  setup(t, (command) => assert.fail(`Unexpected IPC command: ${command}`));
  const snapshot: ReloginDaemonSnapshot = {
    activeItemId: null, daemonEnabled: false, stateBadge: 'paused',
    pendingWritebackCount: 2, lastScanAt: null, queue: [],
  };
  const received: ReloginDaemonSnapshot[] = [];
  const unsubscribe = await subscribeReloginState((state) => received.push(state));
  await emit('credential-relogin:state-changed', snapshot);
  unsubscribe();
  await emit('credential-relogin:state-changed', snapshot);
  assert.deepEqual(received, [snapshot]);
});
