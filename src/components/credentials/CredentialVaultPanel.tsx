import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import {
  AlertCircle, ArrowDownToLine, Check, CheckCircle2, Clock3, Copy, FileText, Focus, KeyRound,
  LogOut, Pencil, Play, Plus, RefreshCw, Search, ShieldCheck, Square, Trash2, X,
} from 'lucide-react';
import type { CodexAccount } from '../../types/codex';
import type { CredentialRecordSummary, ReloginDaemonSnapshot } from '../../types/credentialVault';
import { credentialVaultService as service, subscribeReloginState } from '../../services/credentialVaultService';
import { ACCOUNTS_CHANGED_EVENT, type AccountSyncEventPayload } from '../../utils/accountSyncEvents';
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
  | { type: 'delete'; records: CredentialRecordSummary[] };

const statusTone = {
  idle: 'muted', running: 'info', waiting_logout_all: 'warning', waiting_manual: 'warning', paused: 'muted',
  queued: 'muted', pending_writeback: 'info', succeeded: 'success', failed: 'danger',
  paused_no_credential: 'warning', normal: 'success', offline: 'danger', unlinked: 'muted',
} as const;

const reasonKeys: Record<string, string> = {
  oauth_token_invalid: 'expired', requires_reauth: 'required',
  manual_trigger: 'manual', writeback_retry: 'writeback',
};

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
  const [records, setRecords] = useState<CredentialRecordSummary[] | null>(null);
  const [queue, setQueue] = useState<ReloginDaemonSnapshot | null>(null);
  const [selected, setSelected] = useState<Set<string>>(() => new Set());
  const [dialog, setDialog] = useState<Dialog | null>(null);
  const [recordsError, setRecordsError] = useState(false);
  const [queueError, setQueueError] = useState(false);
  const [feedback, setFeedback] = useState<{ text: string; error?: boolean } | null>(null);
  const [queueBusy, setQueueBusy] = useState(false);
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

  const visible = useMemo(() => filterCredentialRecords(records ?? [], platform, query), [records, platform, query]);
  const selectedRecords = visible.filter((record) => selected.has(record.id));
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
                  <AlertCircle size={16} />{t(item.status === 'waiting_logout_all' ? 'credentialVault.queue.logoutHint' :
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
            {selectedRecords.length > 0 && <>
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
            <label className="credential-search">
              <Search size={15} />
              <input type="search" placeholder={t('credentialVault.search')} aria-label={t('credentialVault.search')}
                value={query} onChange={(event) => {
                  const next = event.target.value;
                  setQuery(next);
                  const filtering = new Set(filterCredentialRecords(records ?? [], platform, next).map(({ id }) => id));
                  setSelected((prior) => new Set([...prior].filter((id) => filtering.has(id))));
                }} />
            </label>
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
              <th scope="col">{t('credentialVault.password')}</th>
              <th scope="col">{t('credentialVault.totp.title')}</th>
              <th scope="col" title={t('credentialVault.codeFetcherHint')}>{t('credentialVault.codeFetcher')}</th>
              <th scope="col">{t('credentialVault.actions')}</th>
            </tr></thead>
            <tbody>
              {visible.map((record) => {
                const email = maskAccountText(record.email);
                return (
                  <tr key={record.id} data-selected={selected.has(record.id) || undefined}>
                    <td><input type="checkbox" checked={selected.has(record.id)} onChange={() => toggleSelection(record.id)}
                      aria-label={t('credentialVault.selectEmail', { email })} /></td>
                    <th scope="row">
                      <div className="credential-email-row">
                        <span className="credential-email" title={email}>{email}</span>
                        {!platform && <span className="credential-pill" data-tone="muted">{credentialPlatformLabel(record.platform)}</span>}
                      </div>
                      {record.accountStatus && <span className="credential-health" data-tone={statusTone[record.accountStatus]}
                        title={!record.linkedAccountId && record.accountStatus !== 'unlinked' ? t('credentialVault.matchedByEmail') : undefined}>
                        <i />{t(`credentialVault.status.${record.accountStatus}`)}
                      </span>}
                    </th>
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
                      {record.platform === 'codex' && <button type="button"
                        className="btn btn-secondary credential-action credential-logout" disabled={queueBusy}
                        onClick={() => void queueAction(() => service.triggerLogoutThenRelogin(record.id),
                          () => setFeedback({ text: t('credentialVault.queue.requested', { count: 1 }) }))}>
                        <LogOut size={14} />{t('credentialVault.logoutThenRelogin')}
                      </button>}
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
              })}
              {visible.length === 0 && <tr><td colSpan={6}>
                <div className="credential-empty">
                  {t(!records ? recordsError ? 'credentialVault.error.list' : 'common.loading' :
                    records.length > 0 || query.trim() ? 'credentialVault.noMatches' : 'credentialVault.empty')}
                </div>
              </td></tr>}
            </tbody>
          </table>
        </div>
      </section>

      {dialog?.type === 'edit' && <CredentialEditModal initialPlatform={dialog.email ? 'codex' : initialPlatform} record={dialog.record}
        initialEmail={dialog.email} initialAccountId={dialog.accountId}
        accounts={accounts} maskAccountText={maskAccountText} onClose={closeDialog}
        onSave={async (input) => { await service.upsert(input); await refreshRecords(); if (dialog.email) await queueAction(service.scanNow); }} />}
      {dialog?.type === 'import' && <CredentialBatchImportModal initialPlatform={initialPlatform} onClose={closeDialog}
        onImport={async (target, text) => {
          const result = await service.batchImport(target, text);
          await refreshRecords();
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
    </div>
  );
}
