export type CredentialTotpSource = 'vault' | 'mfa_vault' | 'none';
export type CredentialAccountStatus = 'normal' | 'offline' | 'unlinked' | 'banned';
export type CredentialCheckStatus = 'normal' | 'offline' | 'unlinked' | 'banned' | 'check_failed';

export interface CredentialCheckItem {
  credentialId: string;
  accountId: string | null;
  status: CredentialCheckStatus;
  message: string | null;
}

export interface CredentialCheckSummary {
  normal: number;
  offline: number;
  banned: number;
  unlinked: number;
  checkFailed: number;
  results: CredentialCheckItem[];
}

export interface CredentialRecordSummary {
  id: string;
  platform: string;
  email: string;
  linkedAccountId: string | null;
  hasPassword: boolean;
  hasTotp: boolean;
  totpSource: CredentialTotpSource;
  codeFetcherConfigured: boolean;
  codeFetcherType: string | null;
  remark: string | null;
  targetGroupName: string | null;
  lastReloginAt: number | null;
  lastReloginStatus: ReloginQueueStatus | null;
  lastReloginError: string | null;
  createdAt: number;
  updatedAt: number;
  accountStatus: CredentialAccountStatus | null;
  lastCheckStatus: CredentialCheckStatus | null;
  lastCheckError: string | null;
  lastCheckedAt: number | null;
}

export interface CredentialUpsertInput {
  id?: string;
  platform: string;
  email: string;
  linkedAccountId?: string;
  targetGroupName?: string;
  password?: string;
  totpSecret?: string;
  remark?: string;
}

export interface CredentialImportError {
  line: number;
  reason: string;
}

export interface CredentialBatchImportOptions {
  targetGroupName?: string;
  autoRelogin?: boolean;
}

export interface CredentialBatchImportResult {
  imported: number;
  updated: number;
  skipped: number;
  credentialIds: string[];
  errors: CredentialImportError[];
}

export interface MfaSyncResult {
  matched: number;
  alreadyConfigured: number;
  unmatched: number;
}

export interface TotpCodePreview {
  code: string;
  remainingSeconds: number;
  period: number;
}

export type ReloginQueueStatus =
  | 'queued'
  | 'running'
  | 'waiting_logout_all'
  | 'waiting_manual'
  | 'pending_writeback'
  | 'succeeded'
  | 'failed'
  | 'paused_no_credential';

export type ReloginDaemonBadge = 'idle' | 'running' | 'waiting_logout_all' | 'waiting_manual' | 'paused';

export interface ReloginQueueItem {
  id: string;
  platform: string;
  accountId: string | null;
  email: string;
  credentialId: string | null;
  reason: string;
  status: ReloginQueueStatus;
  logoutBeforeRelogin: boolean;
  manualHint: string | null;
  attempts: number;
  maxAttempts: number;
  nextRetryAt: number | null;
  enqueuedAt: number;
  updatedAt: number;
  lastError: string | null;
}

export interface SmsBowerOptions {
  countries: { id: string; name: string; callingCode: string }[];
  services: { code: string; name: string }[];
}

export interface SmsBowerSettings {
  enabled: boolean;
  hasApiKey: boolean;
  baseUrl: string;
  maxPrice: number;
  service: string;
  country: string;
  countryCallingCode: string;
}

export interface ReloginDaemonSnapshot {
  daemonEnabled: boolean;
  stateBadge: ReloginDaemonBadge;
  pendingWritebackCount: number;
  activeItemId: string | null;
  lastScanAt: number | null;
  queue: ReloginQueueItem[];
}
