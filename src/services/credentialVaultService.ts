import { invoke } from '@tauri-apps/api/core';
import { listenSafely } from '../utils/tauriEventListener';
import type {
  CredentialBatchImportResult,
  CredentialRecordSummary,
  CredentialUpsertInput,
  MfaSyncResult,
  ReloginDaemonSnapshot,
  SmsBowerOptions,
  SmsBowerSettings,
  TotpCodePreview,
} from '../types/credentialVault';

export const credentialVaultService = {
  list: (platform?: string, query?: string) =>
    invoke<CredentialRecordSummary[]>('credential_vault_list', { platform, query }),
  upsert: (input: CredentialUpsertInput) =>
    invoke<CredentialRecordSummary>('credential_vault_upsert', { input }),
  batchImport: (platform: string, rawText: string, options: { targetGroupName?: string; autoRelogin?: boolean } = {}) =>
    invoke<CredentialBatchImportResult>('credential_vault_batch_import', { platform, rawText, ...options }),
  delete: (ids: string[]) =>
    invoke<number>('credential_vault_delete', { ids }),
  syncFromMfa: (platform?: string) =>
    invoke<MfaSyncResult>('credential_vault_sync_from_mfa', { platform }),
  getTotpCode: (id: string) =>
    invoke<TotpCodePreview>('credential_vault_get_totp_code', { id }),
  copySecret: (id: string, field: 'password' | 'totp') =>
    invoke<string>('credential_vault_copy_secret', { id, field }),
  exportCredentials: (filter: { ids?: string[]; platform?: string; query?: string }) =>
    invoke<string>('credential_vault_export_credentials', filter),
  checkAccountStatus: (ids?: string[]) =>
    invoke<import('../types/credentialVault').CredentialCheckSummary>('credential_vault_check_account_status', { ids }),
  moveToGroup: (ids: string[], groupName: string | null) =>
    invoke<number>('credential_vault_move_to_group', { ids, groupName }),
  getQueueState: () =>
    invoke<ReloginDaemonSnapshot>('relogin_queue_get_state'),
  setDaemonEnabled: (enabled: boolean) =>
    invoke<ReloginDaemonSnapshot>('relogin_queue_set_daemon_enabled', { enabled }),
  scanNow: () =>
    invoke<ReloginDaemonSnapshot>('relogin_queue_scan_now'),
  triggerLogoutThenRelogin: (credentialId: string) =>
    invoke<ReloginDaemonSnapshot>('relogin_queue_trigger_logout_then_relogin', { credentialId }),
  confirmLogoutComplete: () =>
    invoke<ReloginDaemonSnapshot>('relogin_queue_confirm_logout_complete'),
  triggerNow: (credentialIds: string[]) =>
    invoke<ReloginDaemonSnapshot>('relogin_queue_trigger_now', { credentialIds }),
  removeItem: (itemId: string) =>
    invoke<ReloginDaemonSnapshot>('relogin_queue_remove_item', { itemId }),
  focusWindow: () =>
    invoke<void>('relogin_queue_focus_window'),
  cancelActive: () =>
    invoke<ReloginDaemonSnapshot>('relogin_queue_cancel_active'),
  flushWritebacks: () =>
    invoke<ReloginDaemonSnapshot>('relogin_queue_flush_writebacks'),
  resumeManual: () =>
    invoke<void>('codex_relogin_resume_manual'),
  getSmsBowerSettings: () =>
    invoke<SmsBowerSettings>('credential_vault_get_smsbower'),
  getSmsBowerOptions: () =>
    invoke<SmsBowerOptions>('credential_vault_get_smsbower_options'),
  setSmsBowerSettings: (input: { enabled: boolean; baseUrl: string; apiKey?: string; clearApiKey?: boolean; service?: string; country?: string; maxPrice?: number }) =>
    invoke<SmsBowerSettings>('credential_vault_set_smsbower', input),
};

export function subscribeReloginState(onState: (snapshot: ReloginDaemonSnapshot) => void) {
  return listenSafely<ReloginDaemonSnapshot>('credential-relogin:state-changed', ({ payload }) => onState(payload));
}
