import { useEffect, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { invoke } from '@tauri-apps/api/core';
import { getCurrentWindow } from '@tauri-apps/api/window';
import { writeText } from '@tauri-apps/plugin-clipboard-manager';
import { GripVertical, KeyRound, Mail, X } from 'lucide-react';
import { credentialVaultService as vault, subscribeReloginState } from '../services/credentialVaultService';
import type { CredentialRecordSummary, ReloginDaemonSnapshot, ReloginQueueItem, TotpCodePreview } from '../types/credentialVault';
import './ReloginHelperBarWindow.css';

type Field = 'email' | 'password' | 'code';

function useCode(id?: string) {
  const [preview, setPreview] = useState<TotpCodePreview | null>(null);
  useEffect(() => {
    setPreview(null);
    if (!id) return;
    let stopped = false;
    let timer: number;
    async function refresh(credential: string) {
      try {
        const current = await vault.getTotpCode(credential);
        const expires = Math.floor(Date.now() / 1000) + current.remainingSeconds;
        function tick() {
          if (stopped) return;
          const now = Date.now();
          const remainingSeconds = expires - Math.floor(now / 1000);
          if (remainingSeconds <= 0 || remainingSeconds > current.period) {
            setPreview(null);
            void refresh(credential);
            return;
          }
          setPreview({ ...current, remainingSeconds });
          timer = window.setTimeout(tick, 1000 - now % 1000);
        }
        tick();
      } catch {
        if (!stopped) {
          setPreview(null);
          timer = window.setTimeout(() => void refresh(credential), 3000);
        }
      }
    }
    void refresh(id);
    return () => { stopped = true; window.clearTimeout(timer); };
  }, [id]);
  return preview;
}

function ActiveBar({ item }: { item: ReloginQueueItem }) {
  const { t } = useTranslation();
  const [record, setRecord] = useState<CredentialRecordSummary>();
  const [failed, setFailed] = useState(false);
  const [copied, setCopied] = useState<Field>();
  const [message, setMessage] = useState('');
  const timer = useRef<number | undefined>(undefined);
  const busy = useRef(false);
  const code = useCode(record?.hasTotp ? record.id : undefined);

  useEffect(() => {
    let disposed = false;
    vault.list('codex', item.email).then(rows => {
      if (!disposed) {
        const match = rows.find(row => row.id === item.credentialId);
        setRecord(match);
        setFailed(!match);
      }
    }).catch(() => { if (!disposed) setFailed(true); });
    return () => { disposed = true; };
  }, [item.credentialId, item.email, item.updatedAt]);

  useEffect(() => () => window.clearTimeout(timer.current), []);

  const waitingLogout = item.status === 'waiting_logout_all';
  const waitingManual = item.status === 'waiting_manual';
  const smsProgress = item.manualHint?.startsWith('SMSBower ') ? item.manualHint : '';

  async function act(field: Field | 'cancel' | 'confirm' | 'resume') {
    if (busy.current) return;
    busy.current = true;
    window.clearTimeout(timer.current);
    setCopied(undefined);
    setMessage('');
    try {
      if (field === 'confirm') {
        await vault.confirmLogoutComplete();
        return;
      }
      if (field === 'resume') {
        await vault.resumeManual();
        return;
      }
      if (field === 'cancel') {
        await vault.cancelActive();
        return;
      }
      if (field === 'email') await writeText(item.email);
      else if (!record) return;
      else if (field === 'password') await vault.copySecret(record.id, 'password');
      // Fetch at click time so a delayed timer cannot copy the previous period.
      else await writeText((await vault.getTotpCode(record.id)).code);
      setCopied(field);
      await vault.focusWindow().catch(() => setMessage(t('reloginHelper.focus')));
    } catch {
      setMessage(t('reloginHelper.error'));
    } finally {
      busy.current = false;
      timer.current = window.setTimeout(() => { setCopied(undefined); setMessage(''); }, 1200);
    }
  }

  return <>
    {item.logoutBeforeRelogin && <span className="rh-step">
      {t(waitingLogout ? 'reloginHelper.security' : 'reloginHelper.authorize')}
    </span>}
    <span className="rh-email" title={smsProgress ? `${item.email} · ${smsProgress}` : item.email} aria-live="polite">
      {message || (failed ? t('reloginHelper.error') : smsProgress || item.email)}
    </span>
    {(['email', 'password'] as const).map(field => {
      if (field === 'password' && !record?.hasPassword) return null;
      const Icon = field === 'email' ? Mail : KeyRound;
      return <button key={field} data-copied={copied === field} onClick={() => void act(field)}>
        <Icon size={15} />{t(copied === field ? 'reloginHelper.copied' : 'reloginHelper.' + field)}
      </button>;
    })}
    {record?.hasTotp && <button className="rh-code" title={t('reloginHelper.code')}
      aria-label={t('reloginHelper.code')} data-copied={copied === 'code'} onClick={() => void act('code')}>
      {copied === 'code' ? t('reloginHelper.copied') : code ? <>
        <b>{code.code.slice(0, 3)} {code.code.slice(3)}</b>
        <small>{code.remainingSeconds}s</small>
      </> : '••• •••'}
    </button>}
    {waitingLogout && <button className="rh-continue" onClick={() => void act('confirm')}>
      {t('reloginHelper.confirmLogout')}
    </button>}
    {waitingManual && <button className="rh-continue" onClick={() => void act('resume')}>
      {t('reloginHelper.resume')}
    </button>}
    <button className="rh-cancel" title={t('reloginHelper.cancel')} aria-label={t('reloginHelper.cancel')}
      onClick={() => void act('cancel')}><X size={17} /></button>
  </>;
}

export default function ReloginHelperBarWindow() {
  const { t } = useTranslation();
  const [state, setState] = useState<ReloginDaemonSnapshot>();
  const [error, setError] = useState(false);
  useEffect(() => {
    const system = window.matchMedia('(prefers-color-scheme: dark)');
    const root = document.documentElement;
    let theme = root.dataset.theme || 'system';
    const apply = () => {
      root.dataset.theme = theme === 'system' ? (system.matches ? 'dark' : 'light') : theme;
    };
    apply();
    system.addEventListener('change', apply);
    void invoke<{ theme: string }>('get_general_config').then(config => {
      theme = config.theme;
      apply();
    }).catch(() => {});
    return () => system.removeEventListener('change', apply);
  }, []);

  useEffect(() => {
    let disposed = false;
    let revision = 0;
    let stop: (() => void) | undefined;
    let retry: number;
    const update = (next: ReloginDaemonSnapshot) => {
      if (disposed) return;
      revision++;
      setError(false);
      setState(next);
    };
    async function sync() {
      if (!stop) {
        stop = await subscribeReloginState(update).catch(() => undefined);
        if (disposed) { stop?.(); return; }
      }
      const initial = revision;
      const next = await vault.getQueueState().catch(() => undefined);
      if (disposed) return;
      if (initial === revision) {
        if (next) update(next);
        else setError(true);
      }
      if (!stop || !next) retry = window.setTimeout(sync, 2000);
    }
    void sync();
    return () => { disposed = true; stop?.(); window.clearTimeout(retry); };
  }, []);

  const item = state?.queue.find(entry => entry.id === state.activeItemId);
  useEffect(() => {
    if (state && !item) {
      void getCurrentWindow().hide().catch(() => {});
      void getCurrentWindow().close().catch(() => {});
    }
  }, [state, item]);

  if (state && !item) return null;
  return <main className="relogin-helper" onMouseDown={event => {
    if (event.button === 0 && !(event.target as Element).closest('button')) {
      void getCurrentWindow().startDragging();
    }
  }}>
    <span className="rh-grip" title={t('reloginHelper.drag')}><GripVertical size={18} /></span>
    {item ? <ActiveBar key={item.id + ':' + item.credentialId} item={item} />
      : <span>{t(error ? 'reloginHelper.error' : 'reloginHelper.loading')}</span>}
  </main>;
}
