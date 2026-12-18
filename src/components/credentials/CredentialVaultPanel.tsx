import { Fragment, useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import {
  AlertCircle, ArrowDownToLine, Check, CheckCircle2, ChevronDown, ChevronUp, Clock3, Copy, Download, FileText, Focus, KeyRound,

  Pencil, Play, Plus, RefreshCw, Search, ShieldCheck, Square, Trash2, X,
} from 'lucide-react';
import { isCodexAgentIdentityAccount, isCodexApiKeyAccount, isCodexWebSessionAccount, type CodexAccount } from '../../types/codex';
import type { CredentialRecordSummary, ReloginDaemonSnapshot, SmsBowerOptions, SmsBowerSettings } from '../../types/credentialVault';
import { credentialVaultService as service, credentialVaultService, subscribeReloginState } from '../../services/credentialVaultService';
import { ACCOUNTS_CHANGED_EVENT, type AccountSyncEventPayload } from '../../utils/accountSyncEvents';
import { getCodexAccountGroups, invalidateCodexGroupCache, type CodexAccountGroup } from '../../services/codexAccountGroupService';
import { subscribeTauriEvent } from '../../utils/tauriEventListener';
import { CredentialAccessDialog, copyCredentialField, useTotpPreview, type CopyField } from './CredentialAccessDialog';
import { CredentialBatchImportModal } from './CredentialBatchImportModal';
import { CredentialDialog } from './CredentialDialog';
import { CredentialEditModal } from './CredentialEditModal';
import {
  CREDENTIAL_PLATFORMS, credentialError, credentialPlatformLabel, filterCredentialRecords, needsReloginAction, normalizeCredentialEmail, queueItemControls,
} from './credentialVaultModel';
import './CredentialVaultPanel.css';

type Dialog =
  | { type: 'edit'; record?: CredentialRecordSummary; email?: string; accountId?: string }
  | { type: 'import' }
  | { type: 'access'; record: CredentialRecordSummary; guide: boolean }
  | { type: 'delete'; records: CredentialRecordSummary[] }
  | { type: 'group'; records: CredentialRecordSummary[] };

const statusTone = {
  idle: 'muted', running: 'info', waiting_logout_all: 'warning', waiting_manual: 'warning', paused: 'muted',
  queued: 'muted', pending_writeback: 'info', succeeded: 'success', failed: 'danger',
  paused_no_credential: 'warning', normal: 'success', offline: 'danger', unlinked: 'muted',
  banned: 'danger', check_failed: 'warning',
} as const;

const reasonKeys: Record<string, string> = {
  oauth_token_invalid: 'expired', requires_reauth: 'required',
  manual_trigger: 'manual', writeback_retry: 'writeback',
};

const SMS_SERVICE_PRESETS = [
  { code: 'dr', name: 'OpenAI' }, { code: 'tg', name: 'Telegram' }, { code: 'go', name: 'Google' },
  { code: 'fb', name: 'Facebook' }, { code: 'wa', name: 'WhatsApp' }, { code: 'ig', name: 'Instagram' },
  { code: 'tw', name: 'X / Twitter' }, { code: 'am', name: 'Amazon' }, { code: 'mm', name: 'Microsoft' },
];
const SMS_COUNTRY_PRESETS = [
  { id: 'usa', name: '美国', callingCode: '+1' }, { id: 'uk', name: '英国', callingCode: '+44' },
  { id: 'ca', name: '加拿大', callingCode: '+1' }, { id: 'fr', name: '法国', callingCode: '+33' },
  { id: 'de', name: '德国', callingCode: '+49' }, { id: 'jp', name: '日本', callingCode: '+81' },
  { id: 'sg', name: '新加坡', callingCode: '+65' }, { id: 'au', name: '澳大利亚', callingCode: '+61' },
];
const SMS_PRICE_PRESETS = ['0.10', '0.13', '0.15', '0.20', '0.30', '0.50'];
const SMS_COLLAPSE_KEY = 'cockpit.smsbower.settings.collapsed';

function SmsBowerSettingsCard() {
  const { t } = useTranslation();
  const [settings, setSettings] = useState<SmsBowerSettings | null>(null);
  const [apiKey, setApiKey] = useState('');
  const [baseUrl, setBaseUrl] = useState('https://smsbower.app');
  const [service, setService] = useState('dr');
  const [country, setCountry] = useState('usa');
  const [maxPrice, setMaxPrice] = useState('0.13');
  const [options, setOptions] = useState<SmsBowerOptions>({ countries: [], services: [] });
  const [customService, setCustomService] = useState(false);
  const [pricePreset, setPricePreset] = useState(SMS_PRICE_PRESETS.includes('0.13') ? '0.13' : 'custom');
  const [collapsed, setCollapsed] = useState(() => {
    try { return window.localStorage.getItem(SMS_COLLAPSE_KEY) === '1'; } catch { return false; }
  });
  const [busy, setBusy] = useState(false);
  const [feedback, setFeedback] = useState<string | null>(null);
  const [error, setError] = useState(false);
  const setPrice = (value: string) => {
    setMaxPrice(value);
    setPricePreset(SMS_PRICE_PRESETS.includes(value) ? value : 'custom');
  };
  useEffect(() => {
    let alive = true;
    const smsApi = { get: () => credentialVaultService.getSmsBowerSettings(), options: () => credentialVaultService.getSmsBowerOptions() };
    void smsApi.get().then((value) => {
      if (!alive) return;
      setSettings(value);
      setBaseUrl(value.baseUrl || 'https://smsbower.app');
      setService(value.service); setCountry(value.country); setPrice(String(value.maxPrice)); setCustomService(false);
      void smsApi.options().then((next) => { if (alive) setOptions(next); }).catch(() => {});
    }).catch(() => { if (alive) setError(true); });
    return () => { alive = false; };
  }, []);
  const serviceOptions = [...SMS_SERVICE_PRESETS];
  for (const entry of options.services) {
    if (!serviceOptions.some((preset) => preset.code === entry.code)) serviceOptions.push({ code: entry.code, name: entry.name || entry.code });
  }
  if (service.trim() && !serviceOptions.some((entry) => entry.code === service.trim())) {
    serviceOptions.push({ code: service.trim(), name: t('credentialVault.smsbower.customCode') });
  }
  const countryOptions = [
    ...SMS_COUNTRY_PRESETS.map((entry) => ({ ...entry, label: `${entry.name} (${entry.id} · ${entry.callingCode})` })),
    ...options.countries
      .filter((entry) => !SMS_COUNTRY_PRESETS.some((preset) => preset.id === entry.id))
      .map((entry) => ({ ...entry, label: `${entry.name} (${entry.id} · ${entry.callingCode})` }))
      .sort((left, right) => left.name.localeCompare(right.name)),
  ];
  if (country.trim() && !countryOptions.some((entry) => entry.id === country)) {
    countryOptions.push({ id: country, name: country, callingCode: t('credentialVault.smsbower.customCountryHint'), label: `${country}` });
  }
  const selectedService = customService ? '__custom__' : service.trim();
  const toggleCollapsed = () => setCollapsed((value) => {
    const next = !value;
    try { window.localStorage.setItem(SMS_COLLAPSE_KEY, next ? '1' : '0'); } catch { /* Storage can be unavailable in older WebViews. */ }
    return next;
  });
  const saveSms = (input: { enabled: boolean; baseUrl: string; apiKey?: string; clearApiKey?: boolean; service?: string; country?: string; maxPrice?: number }) => credentialVaultService.setSmsBowerSettings(input);
  const save = async (enabled: boolean) => {
    const price = Number(maxPrice);
    if (!service.trim() || !country.trim() || !Number.isFinite(price) || price <= 0 || price > 1_000_000) {
      setError(true); setFeedback(t('credentialVault.smsbower.invalid')); return;
    }
    setBusy(true); setFeedback(null); setError(false);
    try {
      const value = await saveSms({
        enabled, baseUrl, service: service.trim(), country: country.trim(), maxPrice: price,
        ...(apiKey.trim() ? { apiKey: apiKey.trim() } : {}),
      });
      setSettings(value); setBaseUrl(value.baseUrl); setService(value.service); setCountry(value.country); setPrice(String(value.maxPrice)); setCustomService(false); setApiKey('');
      setFeedback(t('credentialVault.smsbower.saved'));
    } catch (failure) {
      setError(true); setFeedback(`${t('credentialVault.smsbower.saveFailed')} ${String(failure)}`);
    } finally { setBusy(false); }
  };
  const clear = async () => {
    if (!settings || !window.confirm(t('credentialVault.smsbower.clearConfirm'))) return;
    setBusy(true); setFeedback(null); setError(false);
    try {
      const value = await saveSms({ enabled: settings.enabled, baseUrl, clearApiKey: true });
      setSettings(value); setService(value.service); setCountry(value.country); setPrice(String(value.maxPrice)); setApiKey('');
      setFeedback(t('credentialVault.smsbower.cleared'));
    } catch (failure) {
      setError(true); setFeedback(`${t('credentialVault.smsbower.saveFailed')} ${String(failure)}`);
    } finally { setBusy(false); }
  };
  const countrySummary = countryOptions.find((entry) => entry.id === country)?.label || country || '—';
  const serviceSummary = serviceOptions.find((entry) => entry.code === service.trim())?.name || service || '—';
  return <section className="credential-card" aria-labelledby="smsbower-settings-title">
    <header className="credential-card-header">
      <div className="credential-heading">
        <span className="credential-heading-icon"><ShieldCheck size={19} /></span>
        <h2 id="smsbower-settings-title">{t('credentialVault.smsbower.title')}</h2>
        <span className="credential-pill" data-tone={settings?.enabled ? 'success' : 'muted'}>
          {settings?.enabled ? t('credentialVault.smsbower.enabled') : t('credentialVault.smsbower.disabled')}
        </span>
        <button type="button" className="credential-icon-button credential-collapse-toggle" aria-expanded={!collapsed}
          aria-controls="smsbower-settings-body" aria-label={t('credentialVault.smsbower.toggle')} onClick={toggleCollapsed}>
          {collapsed ? <ChevronDown size={17} /> : <ChevronUp size={17} />}
        </button>
      </div>
    </header>
    {collapsed && <div className="credential-sms-collapsed-summary">
      <span>{serviceSummary}</span><span aria-hidden="true">/</span><span>{countrySummary}</span>
      <span aria-hidden="true">/</span><span>${maxPrice || '—'}</span>
    </div>}
    {!collapsed && <div id="smsbower-settings-body" className="credential-settings-grid">
      <p className="credential-settings-hint">{t('credentialVault.smsbower.hint')}</p>
      <label className="credential-settings-field">
        <span>{t('credentialVault.smsbower.apiKey')}</span>
        <input type="password" autoComplete="new-password" value={apiKey} disabled={busy}
          placeholder={settings?.hasApiKey ? t('credentialVault.smsbower.keyStored') : t('credentialVault.smsbower.apiKeyPlaceholder')}
          onChange={(event) => setApiKey(event.target.value)} />
      </label>
      <label className="credential-settings-field">
        <span>{t('credentialVault.smsbower.baseUrl')}</span>
        <input type="url" value={baseUrl} disabled={busy}
          onChange={(event) => setBaseUrl(event.target.value)} />
      </label>
      <label className="credential-settings-field">
        <span>{t('credentialVault.smsbower.service')}</span>
        <select value={selectedService} disabled={busy} aria-label={t('credentialVault.smsbower.service')}
          onChange={(event) => {
            const value = event.target.value;
            if (value === '__custom__') { setCustomService(true); return; }
            setCustomService(false); setService(value);
          }}>
          {serviceOptions.map((entry) => <option key={entry.code} value={entry.code}>{entry.name} ({entry.code})</option>)}
          <option value="__custom__">{t('credentialVault.smsbower.customCode')}</option>
        </select>
      </label>
      {selectedService === '__custom__' && <label className="credential-settings-field">
        <span>{t('credentialVault.smsbower.customCode')}</span>
        <input value={service} disabled={busy} placeholder="dr" aria-label={t('credentialVault.smsbower.customCode')}
          onChange={(event) => setService(event.target.value)} />
      </label>}
      <label className="credential-settings-field">
        <span>{t('credentialVault.smsbower.country')}</span>
        <select value={country} disabled={busy} aria-label={t('credentialVault.smsbower.country')}
          onChange={(event) => setCountry(event.target.value)}>
          {countryOptions.map((entry) => <option key={entry.id} value={entry.id}>{entry.label}</option>)}
        </select>
      </label>
      <label className="credential-settings-field">
        <span>{t('credentialVault.smsbower.maxPrice')}</span>
        <select value={pricePreset} disabled={busy} aria-label={t('credentialVault.smsbower.maxPrice')}
          onChange={(event) => {
            const value = event.target.value;
            setPricePreset(value);
            if (value !== 'custom') setMaxPrice(value);
          }}>
          {SMS_PRICE_PRESETS.map((value) => <option key={value} value={value}>${value} USD</option>)}
          <option value="custom">{t('credentialVault.smsbower.customPrice')}</option>
        </select>
      </label>
      {pricePreset === 'custom' && <label className="credential-settings-field">
        <span>{t('credentialVault.smsbower.customPrice')}</span>
        <input type="number" min="0" step="any" value={maxPrice} disabled={busy}
          aria-label={t('credentialVault.smsbower.customPrice')}
          onChange={(event) => setMaxPrice(event.target.value)} />
      </label>}
      <dl className="credential-settings-facts">
        <div><dt>{t('credentialVault.smsbower.service')}</dt><dd>{service || '—'}</dd></div>
        <div><dt>{t('credentialVault.smsbower.country')}</dt><dd>{countrySummary}</dd></div>
        <div><dt>{t('credentialVault.smsbower.maxPrice')}</dt><dd>${maxPrice || '—'} USD</dd></div>
      </dl>
      <div className="credential-settings-actions">
        <button type="button" className="btn btn-primary credential-action" disabled={busy} onClick={() => void save(!settings?.enabled)}>
          {settings?.enabled ? t('credentialVault.smsbower.disable') : t('credentialVault.smsbower.enable')}
        </button>
        <button type="button" className="btn btn-secondary credential-action" disabled={busy} onClick={() => void save(Boolean(settings?.enabled))}>
          {t('credentialVault.smsbower.save')}
        </button>
        <button type="button" className="btn btn-secondary credential-action" disabled={busy || !settings?.hasApiKey} onClick={() => void clear()}>
          {t('credentialVault.smsbower.clearKey')}
        </button>
      </div>
      {feedback && <div className={error ? 'credential-inline-error' : 'credential-feedback'} role={error ? 'alert' : 'status'}>
        {error ? <AlertCircle size={16} /> : <Check size={16} />}{feedback}
      </div>}
    </div>}
  </section>;
}

function ReloginShortcuts({ record }: { record: CredentialRecordSummary }) {
  const { t } = useTranslation();
  const { code, remaining, failed } = useTotpPreview(record.hasTotp ? record.id : null);
  const [copying, setCopying] = useState(false);
  const [copied, setCopied] = useState<CopyField | null>(null);
  const [error, setError] = useState(false);
  useEffect(() => {
    if (!copied) return;
    const timer = window.setTimeout(() => setCopied(null), 1500);
    return () => window.clearTimeout(timer);
  }, [copied]);

  async function copy(field: CopyField) {
    setCopying(true);
    setCopied(null);
    setError(false);
    try {
      await copyCredentialField(record, field);
      setCopied(field);
    } catch {
      setError(true);
    } finally {
      setCopying(false);
    }
  }

  function copyButton(field: CopyField, label: string) {
    return <button type="button" className="btn btn-secondary credential-action"
      disabled={copying || (field === 'totp' && !code)} onClick={() => void copy(field)}>
      {copied === field ? <Check size={14} /> : <Copy size={14} />}
      <span aria-live="polite">{copied === field ? t('credentialVault.queue.copied') : label}</span>
    </button>;
  }

  return <>
    {copyButton('email', t('credentialVault.guide.copyEmail'))}
    {record.hasPassword && copyButton('password', t('credentialVault.guide.copyPassword'))}
    {record.hasTotp && <>
      <span className="credential-live-code">
        <strong>{code ?? '—'}</strong>
        <span>{t(failed ? 'credentialVault.totp.retrying' : code ? 'credentialVault.totp.remaining' : 'common.loading',
          { count: remaining })}</span>
      </span>
      {copyButton('totp', t('credentialVault.totp.copy'))}
    </>}
    {error && <span className="credential-row-error" role="alert">{t('credentialVault.error.copy')}</span>}
  </>;
}

export function CredentialVaultPanel({ defaultPlatform, maskAccountText, accounts }: {
  defaultPlatform: string;
  maskAccountText: (text: string) => string;
  accounts: CodexAccount[];
}) {
  const { t } = useTranslation();
  const [platform, setPlatform] = useState(defaultPlatform);
  const [query, setQuery] = useState('');
  const [groupFilter, setGroupFilter] = useState('all');
  const [statusFilter, setStatusFilter] = useState('all');
  const [completenessFilter, setCompletenessFilter] = useState('all');
  const [displayMode, setDisplayMode] = useState<'flat' | 'grouped'>('flat');
  const [collapsedGroups, setCollapsedGroups] = useState<Set<string>>(() => new Set());
  const [accountGroups, setAccountGroups] = useState<CodexAccountGroup[]>([]);
  const [exportRequest, setExportRequest] = useState<{ ids: string[]; scope: 'selected' | 'filtered' | 'single' } | null>(null);
  const [checkBusy, setCheckBusy] = useState(false);
  const [groupBusy, setGroupBusy] = useState(false);
  const [groupError, setGroupError] = useState<string | null>(null);
  const [groupTarget, setGroupTarget] = useState('__ungrouped__');
  const [newGroupName, setNewGroupName] = useState('');
  const [records, setRecords] = useState<CredentialRecordSummary[] | null>(null);
  const [queue, setQueue] = useState<ReloginDaemonSnapshot | null>(null);
  const [selected, setSelected] = useState<Set<string>>(() => new Set());
  const [dialog, setDialog] = useState<Dialog | null>(null);
  const [recordsError, setRecordsError] = useState(false);
  const [queueError, setQueueError] = useState(false);
  const [feedback, setFeedback] = useState<{ text: string; error?: boolean } | null>(null);
  const [queueBusy, setQueueBusy] = useState(false);
  const [exportBusy, setExportBusy] = useState(false);
  const [syncBusy, setSyncBusy] = useState(false);
  const [deleteBusy, setDeleteBusy] = useState(false);
  const [deleteError, setDeleteError] = useState<string | null>(null);
  const recordsVersion = useRef(0);
  const stateVersion = useRef(0);
  const queueActionActive = useRef(false);
  const syncActive = useRef(false);
  const deleteActive = useRef(false);
  const selectAllRef = useRef<HTMLInputElement>(null);

  const refreshRecords = useCallback(async () => {
    const request = ++recordsVersion.current;
    try {
      const result = await service.list();
      if (request === recordsVersion.current) {
        setRecords(result);
        setRecordsError(false);
      }
    } catch {
      if (request === recordsVersion.current) setRecordsError(true);
    }
  }, []);

  const refreshGroups = useCallback(async () => {
    try { setAccountGroups(await getCodexAccountGroups(true)); } catch { /* Keep the last known groups. */ }
  }, []);
  useEffect(() => {
    void refreshGroups();
    return subscribeTauriEvent('codex:account-groups-changed', () => void refreshGroups());
  }, [refreshGroups]);

  const refreshTimer = useRef<number | undefined>(undefined);
  const scheduleRefresh = useCallback(() => {
    if (refreshTimer.current !== undefined) return;
    refreshTimer.current = window.setTimeout(() => {
      refreshTimer.current = undefined;
      void refreshRecords();
    }, 400);
  }, [refreshRecords]);

  const refreshQueue = useCallback(async () => {
    const request = ++stateVersion.current;
    try {
      const result = await service.getQueueState();
      if (request === stateVersion.current) {
        setQueue(result);
        setQueueError(false);
      }
    } catch {
      if (request === stateVersion.current) setQueueError(true);
    }
  }, []);

  useEffect(() => {
    void refreshRecords();
    let disposed = false;
    let unsubscribe: (() => void) | undefined;
    void subscribeReloginState((snapshot) => {
      if (disposed) return;
      stateVersion.current += 1;
      setQueue(snapshot);
      setQueueError(false);
    }).then((stop) => {
      if (disposed) stop();
      else unsubscribe = stop;
    }).catch(() => {
      if (!disposed) setQueueError(true);
    }).finally(() => {
      if (!disposed) void refreshQueue();
    });
    const stopAccounts = [ACCOUNTS_CHANGED_EVENT, 'accounts-changed'].map((event) =>
      subscribeTauriEvent<AccountSyncEventPayload>(event, ({ payload }) => {
        if (!disposed && payload?.platformId === 'codex') scheduleRefresh();
      }));
    return () => {
      disposed = true;
      window.clearTimeout(refreshTimer.current);
      refreshTimer.current = undefined;
      recordsVersion.current += 1;
      stateVersion.current += 1;
      unsubscribe?.();
      stopAccounts.forEach((stop) => stop());
    };
  }, [refreshQueue, refreshRecords, scheduleRefresh]);

  const previousQueue = useRef<ReloginDaemonSnapshot | null>(null);
  useEffect(() => {
    const previous = previousQueue.current;
    previousQueue.current = queue;
    if (!previous || !queue) return;
    const relevantStatus = (status: string) =>
      ['succeeded', 'pending_writeback', 'failed', 'paused_no_credential'].includes(status) ? status : null;
    if (previous.pendingWritebackCount !== queue.pendingWritebackCount ||
        previous.queue.length !== queue.queue.length ||
        queue.queue.some((item, index) => {
          const old = previous.queue[index];
          return old.id !== item.id || old.credentialId !== item.credentialId ||
            relevantStatus(old.status) !== relevantStatus(item.status);
        })) scheduleRefresh();
  }, [queue, scheduleRefresh]);

  const groupNamesByCredential = useMemo(() => {
    const names = new Map<string, string | null>();
    for (const record of records ?? []) {
      let account: CodexAccount | undefined;
      if (record.platform === 'codex') {
        const email = normalizeCredentialEmail(record.email);
        const matches = accounts.filter((entry) => (!record.linkedAccountId || entry.id === record.linkedAccountId)
          && normalizeCredentialEmail(entry.email) === email && !isCodexApiKeyAccount(entry)
          && !isCodexAgentIdentityAccount(entry) && !isCodexWebSessionAccount(entry));
        account = matches.length === 1 ? matches[0] : undefined;
      }
      const actual = account ? accountGroups.find((group) => group.accountIds.includes(account.id))?.name : undefined;
      names.set(record.id, actual ?? record.targetGroupName ?? null);
    }
    return names;
  }, [records, accounts, accountGroups]);
  const groupForRecord = useCallback((record: CredentialRecordSummary) =>
    groupNamesByCredential.get(record.id) ?? record.targetGroupName ?? null, [groupNamesByCredential]);
  const availableGroups = useMemo(() => {
    const names = new Set<string>();
    for (const group of accountGroups) names.add(group.name);
    for (const record of records ?? []) {
      const name = groupNamesByCredential.get(record.id);
      if (name) names.add(name);
    }
    return [...names].sort((left, right) => left.localeCompare(right));
  }, [accountGroups, records, groupNamesByCredential]);
  const groupCounts = useMemo(() => {
    const counts = new Map<string, number>();
    for (const record of records ?? []) {
      if (platform && record.platform !== platform) continue;
      const name = groupNamesByCredential.get(record.id) ?? '__ungrouped__';
      counts.set(name, (counts.get(name) ?? 0) + 1);
    }
    return counts;
  }, [records, groupNamesByCredential, platform]);
  const visible = useMemo(() => filterCredentialRecords(
    records ?? [], platform, query,
    { group: groupFilter, status: statusFilter, completeness: completenessFilter },
    groupForRecord,
  ), [records, platform, query, groupFilter, statusFilter, completenessFilter, groupForRecord]);
  useEffect(() => {
    const matching = new Set(visible.map((record) => record.id));
    setSelected((prior) => {
      const next = new Set([...prior].filter((id) => matching.has(id)));
      return next.size === prior.size ? prior : next;
    });
  }, [visible]);
  const selectedRecords = visible.filter((record) => selected.has(record.id));
  const selectedCodex = selectedRecords.filter((record) => record.platform === 'codex');
  const visibleCodex = visible.filter((record) => record.platform === 'codex');
  const hasActiveFilters = Boolean(query.trim() || platform || groupFilter !== 'all'
    || statusFilter !== 'all' || completenessFilter !== 'all');
  const groupedSections = useMemo(() => {
    const sections = new Map<string, { name: string | null; records: CredentialRecordSummary[] }>();
    for (const record of visible) {
      const key = groupForRecord(record) ?? '__ungrouped__';
      if (!sections.has(key)) sections.set(key, { name: key === '__ungrouped__' ? null : key, records: [] });
      sections.get(key)!.records.push(record);
    }
    return [...sections.entries()].sort(([left], [right]) => {
      if (left === '__ungrouped__') return 1;
      if (right === '__ungrouped__') return -1;
      return left.localeCompare(right);
    }).map(([key, value]) => ({ key, ...value }));
  }, [visible, groupForRecord]);
  const statusSummary = useMemo(() => {
    const summary = { normal: 0, offline: 0, banned: 0, unlinked: 0, check_failed: 0 };
    for (const record of visible) {
      if (record.accountStatus && record.accountStatus in summary) summary[record.accountStatus] += 1;
      if (record.lastCheckStatus === 'check_failed') summary.check_failed += 1;
    }
    return summary;
  }, [visible]);
  const allChecked = visible.length > 0 && selectedRecords.length === visible.length;
  const partiallyChecked = selectedRecords.length > 0 && !allChecked;
  useEffect(() => {
    if (selectAllRef.current) selectAllRef.current.indeterminate = partiallyChecked;
  }, [partiallyChecked]);

  const credentialsById = useMemo(() => new Map(records?.map((record) => [record.id, record])), [records]);
  const additionalPlatforms = useMemo(() => [...new Set(records?.map((record) => record.platform))].filter((id) =>
    !CREDENTIAL_PLATFORMS.some(([known]) => known === id)), [records]);
  const initialPlatform = platform || defaultPlatform;
  const waitingCount = queue?.queue.filter(needsReloginAction).length ?? 0;
  const pendingCount = queue?.pendingWritebackCount ?? 0;
  function requestExport(ids: string[], scope: 'selected' | 'filtered' | 'single') {
    if (!ids.length) { setFeedback({ text: t('credentialVault.export.empty') }); return; }
    setExportRequest({ ids, scope });
  }

  async function performExport(method: 'clipboard' | 'file') {
    if (!exportRequest || exportBusy) return;
    setExportBusy(true); setFeedback(null);
    try {
      const text = await service.exportCredentials({ ids: exportRequest.ids });
      if (!text) { setExportRequest(null); setFeedback({ text: t('credentialVault.export.empty') }); return; }
      const count = text.split('\n\n').filter(Boolean).length;
      if (method === 'clipboard') {
        await navigator.clipboard.writeText(text);
        setFeedback({ text: t('credentialVault.export.copied', { count }) });
      } else {
        const blob = new Blob([text], { type: 'text/plain;charset=utf-8' });
        const url = URL.createObjectURL(blob);
        const anchor = document.createElement('a');
        anchor.href = url; anchor.download = `credentials-${new Date().toISOString().slice(0, 10)}.txt`;
        anchor.click(); window.setTimeout(() => URL.revokeObjectURL(url), 1000);
        setFeedback({ text: t('credentialVault.export.downloaded', { count }) });
      }
      if (exportRequest.scope === 'selected') setSelected(new Set());
      setExportRequest(null);
    } catch (failure) {
      setExportRequest(null);
      setFeedback({
        text: t('credentialVault.export.actionFailed', { method: t(method === 'clipboard' ? 'credentialVault.export.clipboard' : 'credentialVault.export.file'), error: String(failure) }),
        error: true,
      });
    } finally { setExportBusy(false); }
  }

  async function checkAccountStatus(ids: string[]) {
    if (checkBusy || !ids.length) return;
    setCheckBusy(true); setFeedback(null);
    try {
      const summary = await service.checkAccountStatus(ids);
      setFeedback({ text: t('credentialVault.check.result', {
        normal: summary.normal, offline: summary.offline, banned: summary.banned,
        unlinked: summary.unlinked, failed: summary.checkFailed,
      }) });
      await refreshRecords();
    } catch (failure) {
      setFeedback({ text: credentialError(t, failure, 'credentialVault.error.check'), error: true });
    } finally { setCheckBusy(false); }
  }

  function showMoveGroup(records: CredentialRecordSummary[]) {
    setGroupError(null);
    const groups = new Set(records.map(groupForRecord));
    setGroupTarget(groups.size === 1 ? groups.values().next().value ?? '__ungrouped__' : '__ungrouped__');
    setNewGroupName('');
    setDialog({ type: 'group', records });
  }

  async function moveToGroup(records: CredentialRecordSummary[]) {
    if (groupBusy) return;
    const target = groupTarget === '__new__' ? newGroupName.trim() : groupTarget === '__ungrouped__' ? null : groupTarget;
    if (groupTarget === '__new__' && !target) { setGroupError(t('credentialVault.group.nameRequired')); return; }
    setGroupBusy(true); setGroupError(null);
    try {
      const count = await service.moveToGroup(records.map((record) => record.id), target);
      invalidateCodexGroupCache();
      await refreshGroups();
      await refreshRecords();
      setDialog(null);
      setFeedback({ text: t('credentialVault.group.moved', { count }) });
    } catch (failure) {
      setGroupError(credentialError(t, failure, 'credentialVault.error.group'));
    } finally { setGroupBusy(false); }
  }

  const closeDialog = () => setDialog(null);

  async function queueAction(action: () => Promise<ReloginDaemonSnapshot | void>, onSuccess?: () => void) {
    if (queueActionActive.current) return;
    queueActionActive.current = true;
    setQueueBusy(true);
    setFeedback(null);
    const version = stateVersion.current;
    try {
      const result = await action();
      if (result && version === stateVersion.current) {
        stateVersion.current += 1;
        setQueue(result);
        setQueueError(false);
      }
      onSuccess?.();
    } catch (failure) {
      setFeedback({ text: credentialError(t, failure, 'credentialVault.error.queueAction'), error: true });
    } finally {
      queueActionActive.current = false;
      setQueueBusy(false);
    }
  }

  function trigger(items: CredentialRecordSummary[]) {
    if (!items.length) return;
    void queueAction(() => service.triggerNow(items.map(({ id }) => id)), () => {
      if (items.length === 1 && items[0].platform !== 'codex') {
        setDialog({ type: 'access', record: items[0], guide: true });
      } else {
        setFeedback({ text: t('credentialVault.queue.requested', { count: items.length }) });
      }
    });
  }

  async function syncMfa() {
    if (syncActive.current) return;
    syncActive.current = true;
    setSyncBusy(true);
    setFeedback(null);
    try {
      const result = await service.syncFromMfa(platform || undefined);
      setFeedback({ text: t('credentialVault.syncResult', { ...result }) });
      await refreshRecords();
    } catch (failure) {
      setFeedback({ text: credentialError(t, failure, 'credentialVault.error.sync'), error: true });
    } finally {
      syncActive.current = false;
      setSyncBusy(false);
    }
  }

  async function deleteCredentials(items: CredentialRecordSummary[]) {
    if (deleteActive.current) return;
    deleteActive.current = true;
    setDeleteBusy(true);
    setDeleteError(null);
    try {
      const ids = items.map(({ id }) => id);
      const count = await service.delete(ids);
      setSelected((prior) => new Set([...prior].filter((id) => !ids.includes(id))));
      closeDialog();
      setFeedback({ text: t('credentialVault.delete.result', { count }) });
      await refreshRecords();
    } catch (failure) {
      setDeleteError(credentialError(t, failure, 'credentialVault.error.delete'));
    } finally {
      deleteActive.current = false;
      setDeleteBusy(false);
    }
  }

  function showDelete(items: CredentialRecordSummary[]) {
    setDeleteError(null);
    setDialog({ type: 'delete', records: items });
  }

  function toggleSelection(id: string) {
    setSelected((prior) => {
      const next = new Set(prior);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  }

  function resetFilters() {
    setPlatform('');
    setQuery('');
    setGroupFilter('all');
    setStatusFilter('all');
    setCompletenessFilter('all');
    setSelected(new Set());
  }

  function renderRecordRow(record: CredentialRecordSummary) {
    const email = maskAccountText(record.email);
    const groupName = groupForRecord(record);
    const checkedAt = record.lastCheckedAt ? new Date(record.lastCheckedAt * 1000).toLocaleString() : '';
    const healthTitle = [record.lastCheckError, checkedAt].filter(Boolean).join(' · ')
      || (!record.linkedAccountId && record.accountStatus !== 'unlinked' ? t('credentialVault.matchedByEmail') : undefined);
    return (
      <tr key={record.id} data-selected={selected.has(record.id) || undefined}>
        <td><input type="checkbox" checked={selected.has(record.id)} onChange={() => toggleSelection(record.id)}
          aria-label={t('credentialVault.selectEmail', { email })} /></td>
        <th scope="row">
          <div className="credential-email-row">
            <span className="credential-email" title={email}>{email}</span>
            {!platform && <span className="credential-pill" data-tone="muted">{credentialPlatformLabel(record.platform)}</span>}
          </div>
          {record.accountStatus && <span className="credential-health" data-tone={statusTone[record.accountStatus]} title={healthTitle}>
            <i />{t(`credentialVault.status.${record.accountStatus}`)}
          </span>}
          {record.lastCheckStatus === 'check_failed' && <span className="credential-health" data-tone="warning" title={healthTitle}>
            <AlertCircle size={12} />{t('credentialVault.check.failedShort')}
          </span>}
        </th>
        <td><button type="button" className="credential-pill credential-pill-button" data-tone="muted"
          title={t('credentialVault.group.moveAction')} onClick={() => showMoveGroup([record])}>
          {groupName ?? t('credentialVault.group.ungroupedLabel')}
        </button></td>
        <td>{record.hasPassword ? <span className="credential-pill" data-tone="success">{t('credentialVault.configured')}</span> : <span className="credential-muted">—</span>}</td>
        <td>{record.hasTotp ? <div className="credential-totp-cell">
          <button type="button" className="credential-pill credential-pill-button" data-tone="success"
            aria-label={t('credentialVault.totp.previewFor', { email })}
            onClick={() => setDialog({ type: 'access', record, guide: false })}>{t('credentialVault.configured')}</button>
          {record.totpSource === 'mfa_vault' && <small>{t('credentialVault.totp.fromMfa')}</small>}
        </div> : <span className="credential-muted">—</span>}</td>
        <td title={t('credentialVault.codeFetcherHint')}>{record.codeFetcherConfigured ?
          <span className="credential-pill" data-tone="success">{t('credentialVault.fetcherConfigured')}</span> :
          <span className="credential-muted">—</span>}</td>
        <td><div className="credential-toolbar credential-row-actions">
          <button type="button" className="btn btn-secondary credential-action credential-export-button"
            disabled={exportBusy} title={t('credentialVault.export.row')} aria-label={t('credentialVault.export.row', { email })}
            onClick={() => requestExport([record.id], 'single')}><Download size={14} /></button>
          <button type="button" className="btn btn-secondary credential-action credential-relogin-button"
            disabled={queueBusy} onClick={() => trigger([record])}><Play size={14} />{t('credentialVault.relogin')}</button>
          <button type="button" className="btn btn-secondary credential-action credential-edit-button"
            title={t('credentialVault.edit.title')} aria-label={t('credentialVault.edit.title')}
            onClick={() => setDialog({ type: 'edit', record })}><Pencil size={14} /></button>
          <button type="button" className="btn credential-action credential-danger-button" onClick={() => showDelete([record])}>
            <Trash2 size={14} />{t('credentialVault.delete.action')}
          </button>
        </div></td>
      </tr>
    );
  }

  return (
    <div className="credential-vault">
      <section className="credential-card" aria-labelledby="credential-queue-title">
        <header className="credential-card-header">
          <div className="credential-heading">
            <span className="credential-heading-icon"><Clock3 size={19} /></span>
            <h2 id="credential-queue-title">{t('credentialVault.queue.title')}</h2>
            {queue && <span className="credential-pill" data-tone={statusTone[queue.stateBadge]}>
              <i />{waitingCount && !queue.activeItemId
                ? t('credentialVault.queue.waitingCount', { count: waitingCount })
                : t(`credentialVault.status.${queue.stateBadge}`)}
            </span>}
          </div>
          <div className="credential-queue-controls">
            {queue && <span className="credential-muted credential-daemon-caption">
              {t(queue.daemonEnabled ? 'credentialVault.queue.daemonOn' : 'credentialVault.queue.daemonOff', { count: pendingCount })}
            </span>}
            {queue && <button type="button" role="switch" aria-checked={queue.daemonEnabled}
              className="credential-switch" aria-label={t('credentialVault.queue.toggle')} disabled={queueBusy}
              onClick={() => void queueAction(() => service.setDaemonEnabled(!queue.daemonEnabled))}><span /></button>}
            <button type="button" className="btn btn-secondary credential-action" disabled={queueBusy}
              onClick={() => void queueAction(service.scanNow, scheduleRefresh)}>
              <RefreshCw size={14} />{t('credentialVault.queue.scan')}
            </button>
            <button type="button" className={`btn ${pendingCount ? 'btn-primary' : 'btn-secondary'} credential-action`}
              disabled={queueBusy || !pendingCount} onClick={() => void queueAction(service.flushWritebacks)}>
              <ArrowDownToLine size={14} />{t('credentialVault.queue.flush')}
            </button>
          </div>
        </header>
        {queueError && <div className="credential-inline-error" role="alert">
          <AlertCircle size={16} />{t('credentialVault.error.queueRead')}
          <button type="button" className="btn btn-secondary credential-action" onClick={() => void refreshQueue()}>{t('common.retry')}</button>
        </div>}
        {!queue && !queueError && <div className="credential-empty" role="status">{t('common.loading')}</div>}
        {queue?.queue.length === 0 && <div className="credential-empty credential-queue-empty">
          <span className="credential-ready-icon"><CheckCircle2 size={24} /></span>
          <span>{t('credentialVault.queue.empty')}</span>
        </div>}
        {!!queue?.queue.length && <ul className="credential-queue">
          {queue.queue.map((item) => {
            const { active, removable, canGuide } = queueItemControls(item, queue.activeItemId);
            const smsProgress = active && item.manualHint?.startsWith('SMSBower ') ? item.manualHint : null;
            const linked = item.credentialId ? credentialsById.get(item.credentialId) : undefined;
            const record = linked && linked.platform === item.platform
              && normalizeCredentialEmail(linked.email) === normalizeCredentialEmail(item.email)
              && (!linked.linkedAccountId || linked.linkedAccountId === item.accountId) ? linked : undefined;
            const needsRecord = item.status === 'paused_no_credential' || (needsReloginAction(item) && !record);
            return (
              <li key={item.id} className="credential-queue-item">
                <div className="credential-queue-row">
                  <div className="credential-queue-meta">
                    <div className="credential-queue-identity">
                      <strong>{maskAccountText(item.email)}</strong>
                      <span className="credential-pill" data-tone="muted">{credentialPlatformLabel(item.platform)}</span>
                      <span className="credential-pill" data-tone={statusTone[item.status]}>{t(`credentialVault.status.${item.status}`)}</span>
                    </div>
                    <div className="credential-queue-details credential-muted">
                      {t(`credentialVault.queue.reason.${reasonKeys[item.reason] ?? 'unknown'}`)}

                    </div>
                  </div>
                  <div className="credential-toolbar credential-row-actions">
                    {active && item.status === 'waiting_logout_all' && <button type="button"
                      className="btn btn-primary credential-action" disabled={queueBusy}
                      onClick={() => void queueAction(service.confirmLogoutComplete)}>
                      <Check size={14} />{t('credentialVault.queue.confirmLogout')}
                    </button>}
                    {active && record && <ReloginShortcuts key={record.id} record={record} />}
                    {active && <button type="button" className="btn btn-secondary credential-action" disabled={queueBusy}
                      onClick={() => void queueAction(service.focusWindow)}><Focus size={14} />{t('credentialVault.queue.focus')}</button>}
                    {needsRecord && <button type="button" className="btn btn-secondary credential-action"
                      disabled={!records || queueBusy}
                      onClick={() => setDialog({ type: 'edit', record: linked, email: item.email, accountId: item.accountId ?? undefined })}>
                      <Pencil size={14} />{t(linked ? 'credentialVault.edit.title' : 'credentialVault.edit.add')}
                    </button>}
                    {record && needsReloginAction(item) && !needsRecord && <button type="button"
                      className="btn btn-primary credential-action" disabled={queueBusy} onClick={() => trigger([record])}>
                      <Play size={14} />{t('credentialVault.relogin')}
                    </button>}
                    {active && <button type="button" className="btn btn-secondary credential-action" disabled={queueBusy}
                      onClick={() => void queueAction(service.cancelActive)}><Square size={13} />{t(item.status === 'waiting_logout_all' ? 'credentialVault.queue.cancelLogout' : 'credentialVault.queue.cancel')}</button>}
                    {canGuide && record && <button type="button" className="btn btn-secondary credential-action"
                      onClick={() => setDialog({ type: 'access', record, guide: true })}>
                      <Play size={14} />{t('credentialVault.guide.title')}
                    </button>}
                    {removable && <button type="button" className="btn btn-secondary credential-action" disabled={queueBusy}
                      onClick={() => void queueAction(() => service.removeItem(item.id))}>
                      <X size={14} />{t('credentialVault.queue.remove')}
                    </button>}
                  </div>
                </div>
                {needsRecord && <div className="credential-manual-hint">
                  <AlertCircle size={16} />{t('credentialVault.queue.addFirst')}
                </div>}
                {(active || item.status === 'waiting_manual') && <div className="credential-manual-hint">
                  <AlertCircle size={16} />{smsProgress ?? t(item.status === 'waiting_logout_all' ? 'credentialVault.queue.logoutHint' :
                    active ? 'credentialVault.queue.manualWindow' :
                    canGuide ? 'credentialVault.queue.manualProvider' : 'credentialVault.queue.manualWorkspace')}
                </div>}
                {item.lastError && <div className="credential-row-error">{credentialError(t, item.lastError, 'credentialVault.error.queueAction')}</div>}
              </li>
            );
          })}
        </ul>}
      </section>

      {feedback && <div className={feedback.error ? 'credential-inline-error' : 'credential-feedback'} role={feedback.error ? 'alert' : 'status'}>
        {feedback.error ? <AlertCircle size={16} /> : <Check size={16} />}{feedback.text}
        <button type="button" className="credential-icon-button" aria-label={t('common.close')} onClick={() => setFeedback(null)}><X size={15} /></button>
      </div>}

      <SmsBowerSettingsCard />

      <section className="credential-card" aria-labelledby="credential-list-title">
        <header className="credential-card-header credential-library-header">
          <div className="credential-heading">
            <span className="credential-heading-icon"><KeyRound size={19} /></span>
            <h2 id="credential-list-title">{t('credentialVault.title')}</h2>
            <span className="credential-pill" data-tone="muted">{t('credentialVault.count', { count: visible.length })}</span>
          </div>
          <div className="credential-toolbar credential-library-actions">
            <button type="button" className="btn btn-primary credential-action" onClick={() => setDialog({ type: 'edit' })}>
              <Plus size={15} />{t('credentialVault.edit.add')}
            </button>
            <button type="button" className="btn btn-secondary credential-action" onClick={() => setDialog({ type: 'import' })}>
              <FileText size={15} />{t('credentialVault.import.title')}
            </button>
            <button type="button" className="btn btn-secondary credential-action" disabled={syncBusy} onClick={() => void syncMfa()}>
              <ShieldCheck size={15} />{t('credentialVault.sync')}
            </button>
            <button type="button" className="btn btn-secondary credential-action" disabled={exportBusy || selectedRecords.length === 0}
              title={t('credentialVault.export.selectFirst')}
              onClick={() => requestExport(selectedRecords.map((record) => record.id), 'selected')}>
              <Download size={15} />{t('credentialVault.export.selected', { count: selectedRecords.length })}
            </button>
            {hasActiveFilters && <button type="button" className="btn btn-secondary credential-action" disabled={exportBusy || visible.length === 0}
              onClick={() => requestExport(visible.map((record) => record.id), 'filtered')}>
              <Download size={15} />{t('credentialVault.export.filtered', { count: visible.length })}
            </button>}
            {selectedRecords.length > 0 && <>
              <button type="button" className="btn btn-secondary credential-action" onClick={() => showMoveGroup(selectedRecords)}>
                <FileText size={14} />{t('credentialVault.group.batchMove', { count: selectedRecords.length })}
              </button>
              <button type="button" className="btn btn-secondary credential-action" disabled={checkBusy || selectedCodex.length === 0}
                onClick={() => void checkAccountStatus(selectedCodex.map((record) => record.id))}>
                <ShieldCheck size={14} />{t('credentialVault.check.selected', { count: selectedCodex.length })}
              </button>
              <button type="button" className="btn btn-secondary credential-action" disabled={queueBusy}
                onClick={() => trigger(selectedRecords)}><Play size={14} />{t('credentialVault.batchRelogin', { count: selectedRecords.length })}</button>
              <button type="button" className="btn credential-action credential-danger-button" onClick={() => showDelete(selectedRecords)}>
                <Trash2 size={14} />{t('credentialVault.batchDelete', { count: selectedRecords.length })}
              </button>
            </>}
          </div>
          <div className="credential-toolbar credential-filters">
            <select className="credential-filter-select" value={platform} aria-label={t('credentialVault.platform')}
              onChange={(event) => { setPlatform(event.target.value); setSelected(new Set()); }}>
              <option value="">{t('credentialVault.allPlatforms')}</option>
              {CREDENTIAL_PLATFORMS.map(([id, label]) => <option key={id} value={id}>{label}</option>)}
              {additionalPlatforms.map((id) => <option key={id} value={id}>{id}</option>)}
            </select>
            <select className="credential-filter-select" value={groupFilter} aria-label={t('credentialVault.group.filter')}
              onChange={(event) => setGroupFilter(event.target.value)}>
              <option value="all">{t('credentialVault.group.all', { count: [...groupCounts.values()].reduce((sum, count) => sum + count, 0) })}</option>
              <option value="__ungrouped__">{t('credentialVault.group.ungrouped', { count: groupCounts.get('__ungrouped__') ?? 0 })}</option>
              {availableGroups.map((name) => <option key={name} value={name}>{name} ({groupCounts.get(name) ?? 0})</option>)}
            </select>
            <select className="credential-filter-select" value={statusFilter} aria-label={t('credentialVault.statusFilter')}
              onChange={(event) => setStatusFilter(event.target.value)}>
              <option value="all">{t('credentialVault.status.all')}</option>
              {(['normal', 'offline', 'banned', 'unlinked'] as const).map((status) =>
                <option key={status} value={status}>{t(`credentialVault.status.${status}`)}</option>)}
            </select>
            <select className="credential-filter-select" value={completenessFilter} aria-label={t('credentialVault.completeness.filter')}
              onChange={(event) => setCompletenessFilter(event.target.value)}>
              <option value="all">{t('credentialVault.completeness.all')}</option>
              <option value="totp">{t('credentialVault.completeness.totp')}</option>
              <option value="no_totp">{t('credentialVault.completeness.noTotp')}</option>
              <option value="missing_password">{t('credentialVault.completeness.missingPassword')}</option>
            </select>
            <label className="credential-search">
              <Search size={15} />
              <input type="search" placeholder={t('credentialVault.search')} aria-label={t('credentialVault.search')}
                value={query} onChange={(event) => setQuery(event.target.value)} />
            </label>
            <button type="button" className="btn btn-secondary credential-action" onClick={resetFilters}>
              {t('credentialVault.filters.reset')}
            </button>
            <button type="button" className="btn btn-secondary credential-action" onClick={() => setDisplayMode(displayMode === 'flat' ? 'grouped' : 'flat')}>
              {displayMode === 'flat' ? t('credentialVault.view.grouped') : t('credentialVault.view.flat')}
            </button>
            {hasActiveFilters && <button type="button" className="btn btn-secondary credential-action" disabled={checkBusy || visibleCodex.length === 0}
              onClick={() => void checkAccountStatus(visibleCodex.map((record) => record.id))}>
              <ShieldCheck size={14} />{t('credentialVault.check.filtered', { count: visibleCodex.length })}
            </button>}
          </div>
          <div className="credential-status-summary" aria-label={t('credentialVault.check.summary')}>
            {(['normal', 'offline', 'banned', 'unlinked'] as const).map((status) =>
              <span key={status} className="credential-pill" data-tone={statusTone[status]}>
                {t(`credentialVault.status.${status}`)} {statusSummary[status]}
              </span>)}
            <span className="credential-pill" data-tone="warning">{t('credentialVault.check.failedShort')} {statusSummary.check_failed}</span>
          </div>
        </header>

        {recordsError && <div className="credential-inline-error" role="alert">
          <AlertCircle size={16} />{t('credentialVault.error.list')}
          <button type="button" className="btn btn-secondary credential-action" onClick={() => void refreshRecords()}>{t('common.retry')}</button>
        </div>}
        <div className="credential-table-scroll" tabIndex={0} role="region" aria-label={t('credentialVault.title')}>
          <table className="credential-table">
            <thead><tr>
              <th scope="col"><input type="checkbox" ref={selectAllRef} aria-label={t('credentialVault.selectAll')}
                checked={allChecked} disabled={!visible.length}
                onChange={() => setSelected(allChecked ? new Set() : new Set(visible.map(({ id }) => id)))} /></th>
              <th scope="col">{t('credentialVault.email')}</th>
              <th scope="col">{t('credentialVault.group.column')}</th>
              <th scope="col">{t('credentialVault.password')}</th>
              <th scope="col">{t('credentialVault.totp.title')}</th>
              <th scope="col" title={t('credentialVault.codeFetcherHint')}>{t('credentialVault.codeFetcher')}</th>
              <th scope="col">{t('credentialVault.actions')}</th>
            </tr></thead>
            <tbody>
              {displayMode === 'flat' && visible.map(renderRecordRow)}
              {displayMode === 'grouped' && groupedSections.map((section) => {
                const isCollapsed = collapsedGroups.has(section.key);
                const label = section.name ?? t('credentialVault.group.ungroupedLabel');
                return <Fragment key={section.key}>
                  <tr className="credential-group-row">
                    <td colSpan={7}>
                      <button type="button" className="credential-group-toggle" aria-expanded={!isCollapsed}
                        onClick={() => setCollapsedGroups((prior) => {
                          const next = new Set(prior);
                          if (next.has(section.key)) next.delete(section.key);
                          else next.add(section.key);
                          return next;
                        })}>
                        {isCollapsed ? <ChevronDown size={16} /> : <ChevronUp size={16} />}
                        <strong>{label}</strong><span className="credential-muted">({section.records.length})</span>
                      </button>
                    </td>
                  </tr>
                  {!isCollapsed && section.records.map(renderRecordRow)}
                </Fragment>;
              })}
              {visible.length === 0 && <tr><td colSpan={7}>
                <div className="credential-empty">
                  {t(!records ? recordsError ? 'credentialVault.error.list' : 'common.loading' :
                    records.length > 0 || hasActiveFilters ? 'credentialVault.noMatches' : 'credentialVault.empty')}
                </div>
              </td></tr>}
            </tbody>
          </table>
        </div>
      </section>

      {dialog?.type === 'edit' && <CredentialEditModal initialPlatform={dialog.email ? 'codex' : initialPlatform} record={dialog.record}
        initialEmail={dialog.email} initialAccountId={dialog.accountId}
        groups={availableGroups} initialGroupName={dialog.record && groupForRecord(dialog.record)}
        accounts={accounts} maskAccountText={maskAccountText} onClose={closeDialog}
        onSave={async (input) => {
          await service.upsert(input);
          if (input.targetGroupName !== undefined) await refreshGroups();
          await refreshRecords();
          if (dialog.email) await queueAction(service.scanNow);
        }} />}
      {dialog?.type === 'import' && <CredentialBatchImportModal initialPlatform={initialPlatform} onClose={closeDialog}
        onImport={async (target, text, options) => {
          const result = await service.batchImport(target, text, options);
          await refreshRecords();
          if (options.autoRelogin) {
            try { setQueue(await service.getQueueState()); } catch { /* The live queue event refreshes state. */ }
          }
          return result;
        }} />}
      {dialog?.type === 'access' && <CredentialAccessDialog key={dialog.record.id} record={dialog.record}
        maskAccountText={maskAccountText} guide={dialog.guide} onClose={closeDialog} />}
      {dialog?.type === 'delete' && <CredentialDialog title={t('credentialVault.delete.title')} busy={deleteBusy}
        onClose={closeDialog} footer={<>
          <button type="button" className="btn btn-secondary" disabled={deleteBusy} onClick={closeDialog}>{t('common.cancel')}</button>
          <button type="button" className="btn credential-danger-button" disabled={deleteBusy}
            onClick={() => void deleteCredentials(dialog.records)}><Trash2 size={15} />{t('credentialVault.delete.action')}</button>
        </>}>
        <p>{dialog.records.length === 1 ? t('credentialVault.delete.confirmOne', { email: maskAccountText(dialog.records[0].email) }) :
          t('credentialVault.delete.confirmMany', { count: dialog.records.length })}</p>
        {deleteError && <div className="credential-row-error" role="alert">{deleteError}</div>}
      </CredentialDialog>}
      {exportRequest && <CredentialDialog title={t('credentialVault.export.chooseTitle')} busy={exportBusy}
        onClose={() => { if (!exportBusy) setExportRequest(null); }} footer={<>
          <button type="button" className="btn btn-secondary" disabled={exportBusy} onClick={() => setExportRequest(null)}>{t('common.cancel')}</button>
          <button type="button" className="btn btn-secondary" disabled={exportBusy} onClick={() => void performExport('clipboard')}>
            <Copy size={15} />{t('credentialVault.export.clipboard')}
          </button>
          <button type="button" className="btn btn-primary" disabled={exportBusy} onClick={() => void performExport('file')}>
            <Download size={15} />{t('credentialVault.export.file')}
          </button>
        </>}>
        <p>{t(exportRequest.scope === 'filtered' ? 'credentialVault.export.confirmFiltered'
          : exportRequest.scope === 'selected' ? 'credentialVault.export.confirmSelected' : 'credentialVault.export.confirmSingle',
          { count: exportRequest.ids.length })}</p>
        <p className="credential-muted">{t('credentialVault.export.formatHint')}</p>
        <p className="credential-muted">{t('credentialVault.export.methodHint')}</p>
      </CredentialDialog>}
      {dialog?.type === 'group' && <CredentialDialog title={t('credentialVault.group.moveTitle')} busy={groupBusy}
        onClose={() => { if (!groupBusy) closeDialog(); }} footer={<>
          <button type="button" className="btn btn-secondary" disabled={groupBusy} onClick={closeDialog}>{t('common.cancel')}</button>
          <button type="button" className="btn btn-primary" disabled={groupBusy} onClick={() => void moveToGroup(dialog.records)}>
            {t('credentialVault.group.moveAction')}
          </button>
        </>}>
        <p>{t('credentialVault.group.moveHint', { count: dialog.records.length })}</p>
        <label className="credential-settings-field">
          <span>{t('credentialVault.group.target')}</span>
          <select value={groupTarget} disabled={groupBusy} onChange={(event) => setGroupTarget(event.target.value)}>
            <option value="__ungrouped__">{t('credentialVault.group.ungroupedLabel')}</option>
            {availableGroups.map((name) => <option key={name} value={name}>{name}</option>)}
            <option value="__new__">{t('credentialVault.group.newGroup')}</option>
          </select>
        </label>
        {groupTarget === '__new__' && <label className="credential-settings-field">
          <span>{t('credentialVault.group.newGroup')}</span>
          <input value={newGroupName} disabled={groupBusy} maxLength={80} autoFocus onChange={(event) => setNewGroupName(event.target.value)} />
        </label>}
        {groupError && <div className="credential-row-error" role="alert">{groupError}</div>}
      </CredentialDialog>}
    </div>
  );
}
