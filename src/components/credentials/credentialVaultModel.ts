import type { TFunction } from 'i18next';
import type {
  CredentialRecordSummary,
  CredentialUpsertInput,
  ReloginQueueItem,
} from '../../types/credentialVault';
import { normalizeStrictBase32 } from '../../utils/mfaVault';

export const CREDENTIAL_PLATFORMS = [
  ['codex', 'Codex'],
  ['antigravity', 'Antigravity'],
  ['claude', 'Claude'],
  ['github-copilot', 'GitHub Copilot'],
  ['zed', 'Zed'],
  ['windsurf', 'Windsurf'],
  ['kiro', 'Kiro'],
  ['cursor', 'Cursor'],
] as const;

export function credentialPlatformLabel(platform: string) {
  return CREDENTIAL_PLATFORMS.find(([id]) => id === platform)?.[1] ?? platform;
}

export interface CredentialFilters {
  /** `all`, `ungrouped`, or a group name. */
  group?: string;
  /** `all`, `normal`, `offline`, `banned`, or `unlinked`. */
  status?: string;
  /** `all`, `totp`, `no_totp`, or `missing_password`. */
  completeness?: string;
}

export function filterCredentialRecords(
  records: CredentialRecordSummary[],
  platform: string,
  query: string,
  filters: CredentialFilters = {},
  groupName: (record: CredentialRecordSummary) => string | null = (record) => record.targetGroupName ?? null,
) {
  const term = normalizeCredentialEmail(query);
  return records.filter((record) => {
    if (platform && record.platform !== platform) return false;
    const group = groupName(record);
    if (term) {
      const haystack = [record.email, record.remark ?? '', group ?? ''].join('\n').toLowerCase();
      if (!haystack.includes(term)) return false;
    }
    if (filters.group === '__ungrouped__' && group) return false;
    if (filters.group && filters.group !== 'all' && filters.group !== '__ungrouped__' && group !== filters.group) return false;
    if (filters.status && filters.status !== 'all' && record.accountStatus !== filters.status) return false;
    if (filters.completeness === 'totp' && !record.hasTotp) return false;
    if (filters.completeness === 'no_totp' && record.hasTotp) return false;
    if (filters.completeness === 'missing_password' && record.hasPassword) return false;
    return true;
  });
}

export function normalizeCredentialEmail(email: string) {
  return email.trim().toLowerCase();
}

export function isCredentialEmail(email: string) {
  return /^[^@\s,|｜<>]+@[^@\s.,|｜<>]+(?:\.[^@\s.,|｜<>]+)+$/.test(email.trim());
}

export function isCredentialTotp(raw: string): boolean {
  let secret = raw.trim();
  if (!secret) return true;
  if (/^otpauth:/i.test(secret)) {
    try {
      const url = new URL(secret);
      if (url.hostname !== 'totp' || !url.pathname.replace(/\//g, '') || url.username
        || url.password || url.port || url.hash) return false;
      for (const key of ['secret', 'digits', 'period', 'algorithm']) {
        if (url.searchParams.getAll(key).length > 1) return false;
      }
      const digits = url.searchParams.get('digits') ?? '6';
      const period = url.searchParams.get('period') ?? '30';
      const algorithm = url.searchParams.get('algorithm')?.toUpperCase() ?? 'SHA1';
      if (!/^\+?\d+$/.test(digits) || ![6, 7, 8].includes(Number(digits))
        || !/^\+?\d+$/.test(period) || BigInt(period) < 1n || BigInt(period) > 18446744073709551615n
        || !['SHA1', 'SHA256', 'SHA512'].includes(algorithm)) return false;
      secret = url.searchParams.get('secret') ?? '';
    } catch {
      return false;
    }
  }
  const base32 = normalizeStrictBase32(secret)?.replace(/=+$/, '');
  if (!base32 || base32.length < 2) return false;
  const trailingBits = (base32.length * 5) % 8;
  const last = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'.indexOf(base32[base32.length - 1]);
  return trailingBits < 5 && (last & ((1 << trailingBits) - 1)) === 0;
}

export interface CredentialDraft {
  targetGroupName?: string;
  platform: string;
  email: string;
  linkedAccountId: string;
  password: string;
  clearPassword: boolean;
  totpSecret: string;
  clearTotp: boolean;
  remark: string;
}

export function buildCredentialUpsert(draft: CredentialDraft, existing?: CredentialRecordSummary): CredentialUpsertInput {
  const remark = draft.remark.trim();
  return {
    id: existing?.id,
    platform: draft.platform,
    email: draft.email.trim(),
    ...(draft.platform === 'codex' && draft.targetGroupName !== undefined
      ? { targetGroupName: draft.targetGroupName.trim() } : {}),
    linkedAccountId: draft.linkedAccountId === (existing?.linkedAccountId ?? '') ? undefined : draft.linkedAccountId,
    password: draft.clearPassword ? '' : draft.password || undefined,
    totpSecret: draft.clearTotp ? '' : draft.totpSecret.trim() || undefined,
    remark: remark === (existing?.remark ?? '') ? undefined : remark,
  };
}

export function needsReloginAction(item: ReloginQueueItem) {
  return item.status === 'queued' || item.status === 'failed' || item.status === 'paused_no_credential';
}

export function queueItemControls(item: ReloginQueueItem, activeItemId: string | null) {
  const active = activeItemId === item.id && (item.status === 'running' || item.status === 'waiting_logout_all' || item.status === 'waiting_manual');
  return {
    active,
    removable: activeItemId !== item.id && item.status !== 'pending_writeback',
    canGuide: item.platform !== 'codex' && item.status === 'waiting_manual',
  };
}

export function totpExpiryMs(requestAtMs: number, remainingSeconds: number) {
  return Math.floor(requestAtMs / 1000) * 1000 + remainingSeconds * 1000;
}

const errorKeys: Record<string, string> = {
  '邮箱格式无效': 'email',
  '邮箱格式无效或缺少分隔符': 'importColumns',
  '引号字段格式无效': 'importQuotes',
  '平台标识无效': 'platform',
  '2FA URI 格式无效': 'totp',
  '需要有效的 otpauth TOTP URI': 'totp',
  '2FA URI 包含重复参数': 'totp',
  '2FA 算法不受支持': 'totp',
  '2FA 位数无效': 'totp',
  '2FA 周期无效': 'totp',
  '2FA URI 缺少密钥': 'totp',
  '2FA Base32 密钥无效': 'totp',
  '2FA Base32 密钥长度或填充无效': 'totp',
  '该平台已存在同邮箱凭据': 'duplicate',
  '凭据不存在': 'missing',
  '尚未设置密码': 'missingPassword',
  '尚未设置 2FA 密钥': 'missingTotp',
  '当前没有重登窗口': 'missingWindow',
  '请先取消正在进行的重登': 'cancelFirst',
  '请先处理待回写令牌': 'writebackFirst',
  '重登已取消': 'cancelled',
  '重登窗口已关闭': 'windowClosed',
  'Codex OAuth 登录已超时': 'loginTimeout',
  'Codex OAuth 会话已结束或超时': 'loginTimeout',
  'Codex OAuth 令牌交换失败': 'tokenExchange',
  '无法启动 Codex OAuth，请检查回调端口及代理设置': 'oauthStart',
  '无法打开隔离登录窗口': 'oauthWindow',
  '已有 Codex OAuth 会话，请在结束后重试': 'oauthBusy',
  '重登凭据关联已变更，请重新入队': 'linkChanged',
  '关联的 Codex OAuth 账号不存在': 'accountMissing',
  '关联的 Codex OAuth 账号与凭据邮箱不匹配': 'linkMismatch',
  '关联的 Codex OAuth 账号不可用，请核对关联设置': 'linkMismatch',
  '授权账号或工作区与目标凭据不匹配': 'workspaceMismatch',
  '账号授权已发生变化，已保留待回写令牌且未覆盖当前授权': 'staleWriteback',
  '当前令牌已保存，绑定消费者同步失败': 'consumerSync',
  '无法保存 Codex OAuth 账号': 'writeback',
  '无法保存令牌回写进度': 'writeback',
  '无法确认令牌回写完成': 'writeback',
  '新令牌未能加密落盘，请检查凭据库后重新授权': 'stageFailed',
};

export function credentialError(t: TFunction, error: unknown, fallback: string): string {
  const code = typeof error === 'string' ? error : error instanceof Error ? error.message : '';
  const key = Object.prototype.hasOwnProperty.call(errorKeys, code) ? errorKeys[code] : undefined;
  return t(key ? `credentialVault.error.${key}` : fallback);
}
