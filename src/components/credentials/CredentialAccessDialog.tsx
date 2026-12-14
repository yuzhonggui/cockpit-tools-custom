import { useEffect, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { Check, Copy, ExternalLink, Mail, KeyRound } from 'lucide-react';
import { writeText } from '@tauri-apps/plugin-clipboard-manager';
import { credentialVaultService } from '../../services/credentialVaultService';
import type { CredentialRecordSummary, TotpCodePreview } from '../../types/credentialVault';
import { credentialOAuthPage, openCredentialProviderOAuth } from '../../utils/credentialVaultNavigation';
import { CredentialDialog } from './CredentialDialog';
import { credentialError, credentialPlatformLabel, totpExpiryMs } from './credentialVaultModel';
import { ModalErrorMessage } from '../ModalErrorMessage';

export function useTotpPreview(id: string | null) {
  const [preview, setPreview] = useState<(TotpCodePreview & { expiresAt: number }) | null>(null);
  const [failed, setFailed] = useState(false);
  const [now, setNow] = useState(Date.now);
  useEffect(() => {
    if (!id) return;
    let mounted = true;
    let timeout: number;
    const clock = window.setInterval(() => setNow(Date.now()), 250);
    const load = async () => {
      const startedAt = Date.now();
      try {
        const next = await credentialVaultService.getTotpCode(id);
        if (!mounted) return;
        const expiresAt = totpExpiryMs(startedAt, next.remainingSeconds);
        setPreview({ ...next, expiresAt });
        setNow(Date.now());
        setFailed(false);
        timeout = window.setTimeout(() => void load(), Math.max(150, expiresAt - Date.now() + 75));
      } catch {
        if (!mounted) return;
        setPreview(null);
        setFailed(true);
        timeout = window.setTimeout(() => void load(), 5000);
      }
    };
    void load();
    return () => {
      mounted = false;
      window.clearInterval(clock);
      window.clearTimeout(timeout);
    };
  }, [id]);
  const remaining = preview ? Math.max(0, Math.ceil((preview.expiresAt - now) / 1000)) : 0;
  return { code: remaining ? preview?.code : undefined, remaining, period: preview?.period, failed };
}

export type CopyField = 'email' | 'password' | 'totp';

export async function copyCredentialField(record: CredentialRecordSummary, field: CopyField) {
  if (field === 'email') return writeText(record.email);
  if (field === 'password') return writeText(await credentialVaultService.copySecret(record.id, field));
  const current = await credentialVaultService.getTotpCode(record.id);
  await writeText(current.code);
}

export function CredentialAccessDialog({ record, guide, maskAccountText, onClose }: {
  record: CredentialRecordSummary;
  guide: boolean;
  maskAccountText: (text: string) => string;
  onClose: () => void;
}) {
  const { t } = useTranslation();
  const { code, remaining, period, failed } = useTotpPreview(record.hasTotp ? record.id : null);
  const [copying, setCopying] = useState(false);
  const [copied, setCopied] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const oauthPage = credentialOAuthPage(record.platform);

  async function copy(field: CopyField) {
    setCopying(true);
    setError(null);
    setCopied(false);
    try {
      await copyCredentialField(record, field);
      setCopied(true);
    } catch (failure) {
      setError(credentialError(t, failure, 'credentialVault.error.copy'));
    } finally {
      setCopying(false);
    }
  }

  return (
    <CredentialDialog title={t(guide ? 'credentialVault.guide.title' : 'credentialVault.totp.title')}
      busy={copying} onClose={onClose}
      footer={<>
        <button type="button" className="btn btn-secondary" disabled={copying} onClick={onClose}>{t('common.close')}</button>
        {guide && oauthPage && <button type="button" className="btn btn-primary" disabled={copying}
          onClick={() => { onClose(); openCredentialProviderOAuth(record.platform); }}>
          <ExternalLink size={15} />{t('credentialVault.guide.open')}
        </button>}
      </>}>
      <p className="credential-access-email">{maskAccountText(record.email)}</p>
      <ModalErrorMessage message={error} />
      {guide && <>
        <p className="credential-muted">{t(oauthPage ? 'credentialVault.guide.description' : 'credentialVault.guide.noPage',
          { platform: credentialPlatformLabel(record.platform) })}</p>
        <div className="credential-toolbar">
          <button type="button" className="btn btn-secondary credential-action" disabled={copying} onClick={() => void copy('email')}>
            <Mail size={15} />{t('credentialVault.guide.copyEmail')}
          </button>
          <button type="button" className="btn btn-secondary credential-action" disabled={copying || !record.hasPassword}
            onClick={() => void copy('password')}>
            <KeyRound size={15} />{t('credentialVault.guide.copyPassword')}
          </button>
        </div>
      </>}
      {record.hasTotp && <div className="credential-totp-box">
        <div className="credential-totp-info">
          <span className="credential-muted">{t('credentialVault.totp.current')}</span>
          <output className="credential-totp-code">{code ?? '—'}</output>
          <span className="credential-muted">{t(failed ? 'credentialVault.totp.retrying' : remaining ? 'credentialVault.totp.remaining' : 'common.loading', { count: remaining })}</span>
          {!!period && <progress value={remaining} max={period} aria-label={t('credentialVault.totp.timer')} />}
        </div>
        <button type="button" className="btn btn-secondary credential-action" disabled={copying || !code}
          onClick={() => void copy('totp')}>
          <Copy size={15} />{t('credentialVault.totp.copy')}
        </button>
      </div>}
      {copied && <span className="credential-feedback" role="status"><Check size={15} />{t('credentialVault.copied')}</span>}
    </CredentialDialog>
  );
}
