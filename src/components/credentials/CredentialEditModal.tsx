import { useId, useMemo, useRef, useState, type FormEvent } from 'react';
import { useTranslation } from 'react-i18next';
import { Save } from 'lucide-react';
import type { CodexAccount } from '../../types/codex';
import { isCodexAgentIdentityAccount, isCodexApiKeyAccount, isCodexWebSessionAccount } from '../../types/codex';
import type { CredentialRecordSummary, CredentialUpsertInput } from '../../types/credentialVault';
import { ModalErrorMessage } from '../ModalErrorMessage';
import { CredentialDialog } from './CredentialDialog';
import {
  buildCredentialUpsert, CREDENTIAL_PLATFORMS, credentialError, isCredentialEmail,
  isCredentialTotp, normalizeCredentialEmail, type CredentialDraft,
} from './credentialVaultModel';

export function CredentialEditModal({ initialPlatform, initialEmail, initialAccountId, record, accounts, maskAccountText, onSave, onClose }: {
  initialPlatform: string;
  initialEmail?: string;
  initialAccountId?: string;
  record?: CredentialRecordSummary;
  accounts: CodexAccount[];
  maskAccountText: (text: string) => string;
  onSave: (input: CredentialUpsertInput) => Promise<void>;
  onClose: () => void;
}) {
  const { t } = useTranslation();
  const formId = useId();
  const totpHintId = useId();
  const [draft, setDraft] = useState<CredentialDraft>({
    platform: record?.platform ?? initialPlatform,
    email: record?.email ?? initialEmail ?? '',
    linkedAccountId: record?.linkedAccountId ?? initialAccountId ?? '',
    password: '',
    clearPassword: false,
    totpSecret: '',
    clearTotp: false,
    remark: record?.remark ?? '',
  });
  const [error, setError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const submitting = useRef(false);

  const matchingAccounts = useMemo(() => accounts.filter((account) =>
    normalizeCredentialEmail(account.email) === normalizeCredentialEmail(draft.email)
    && !isCodexApiKeyAccount(account) && !isCodexAgentIdentityAccount(account) && !isCodexWebSessionAccount(account)),
  [accounts, draft.email]);

  const badTotp = !draft.clearTotp && !isCredentialTotp(draft.totpSecret);
  function update(payload: Partial<CredentialDraft>) {
    setDraft((value) => ({ ...value, ...payload }));
    setError(null);
  }

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (submitting.current) return;
    if (!isCredentialEmail(draft.email) || badTotp) {
      setError(t(badTotp ? 'credentialVault.error.totp' : 'credentialVault.error.email'));
      return;
    }
    submitting.current = true;
    setSaving(true);
    setError(null);
    try {
      await onSave(buildCredentialUpsert(draft, record));
      onClose();
    } catch (failure) {
      setError(credentialError(t, failure, 'credentialVault.error.save'));
    } finally {
      submitting.current = false;
      setSaving(false);
    }
  }

  return (
    <CredentialDialog title={t(record ? 'credentialVault.edit.title' : 'credentialVault.edit.add')}
      busy={saving} onClose={onClose}
      footer={<>
        <button type="button" className="btn btn-secondary" disabled={saving} onClick={onClose}>{t('common.cancel')}</button>
        <button type="submit" form={formId} className="btn btn-primary" disabled={saving || badTotp}>
          <Save size={15} />{t(saving ? 'credentialVault.saving' : 'common.save')}
        </button>
      </>}>
      <ModalErrorMessage message={error} />
      <form id={formId} className="credential-form" onSubmit={(event) => void submit(event)} autoComplete="off">
        <fieldset disabled={saving} className="credential-fields">
          <div className="credential-fields-grid">
            <label>
              <span>{t('credentialVault.platform')}</span>
              <select value={draft.platform} onChange={(event) => update({ platform: event.target.value, linkedAccountId: '' })}>
                {CREDENTIAL_PLATFORMS.map(([id, label]) => <option key={id} value={id}>{label}</option>)}
                {!CREDENTIAL_PLATFORMS.some(([id]) => id === draft.platform) && <option>{draft.platform}</option>}
              </select>
            </label>
            <label>
              <span>{t('credentialVault.email')}</span>
              <input type="email" required value={draft.email} placeholder="name@example.com" spellCheck={false}
                onChange={(event) => update({ email: event.target.value, linkedAccountId:
                  normalizeCredentialEmail(event.target.value) === normalizeCredentialEmail(draft.email) ? draft.linkedAccountId : '' })} />
            </label>
          </div>
          <label>
            <span>{t('credentialVault.edit.linkedAccount')}</span>
            {draft.platform === 'codex' ?
              <select value={draft.linkedAccountId} onChange={(event) => update({ linkedAccountId: event.target.value })}>
                <option value="">{t('credentialVault.edit.matchByEmail')}</option>
                {draft.linkedAccountId && !matchingAccounts.some((account) => account.id === draft.linkedAccountId) &&
                  <option value={draft.linkedAccountId}>{t('credentialVault.edit.unavailableLink')}</option>}
                {matchingAccounts.map((account, index) => <option key={account.id} value={account.id}>
                  {maskAccountText(account.account_name || account.email)} · {t('credentialVault.edit.matchNumber', { count: index + 1 })}
                </option>)}
              </select> :
              <input value={draft.linkedAccountId} placeholder={t('credentialVault.edit.optionalAccountId')} spellCheck={false}
                onChange={(event) => update({ linkedAccountId: event.target.value.trim() })} />}
          </label>
          <label>
            <span>{t('credentialVault.password')}</span>
            <input type="password" value={draft.password} autoComplete="new-password" disabled={draft.clearPassword}
              placeholder={record ? t('credentialVault.edit.leaveBlank') : undefined}
              onChange={(event) => update({ password: event.target.value })} />
          </label>
          {record?.hasPassword && <label className="credential-checkbox-label">
            <input type="checkbox" checked={draft.clearPassword}
              onChange={(event) => update({ clearPassword: event.target.checked, password: '' })} />
            {t('credentialVault.edit.clearPassword')}
          </label>}
          <label>
            <span>{t('credentialVault.edit.totpSecret')}</span>
            <input type="password" value={draft.totpSecret} spellCheck={false} autoComplete="new-password"
              aria-invalid={badTotp || undefined} aria-describedby={totpHintId} disabled={draft.clearTotp}
              placeholder={record ? t('credentialVault.edit.leaveBlank') : undefined}
              onChange={(event) => update({ totpSecret: event.target.value })} />
            <small id={totpHintId} className={badTotp ? 'credential-field-error' : undefined}>
              {t(badTotp ? 'credentialVault.error.totp' : 'credentialVault.edit.totpFormats')}
            </small>
          </label>
          {record?.totpSource === 'vault' && <label className="credential-checkbox-label">
            <input type="checkbox" checked={draft.clearTotp}
              onChange={(event) => update({ clearTotp: event.target.checked, totpSecret: '' })} />
            {t('credentialVault.edit.clearTotp')}
          </label>}
          {record?.totpSource === 'mfa_vault' && <small>{t('credentialVault.edit.fromMfa')}</small>}
          <label>
            <span>{t('credentialVault.edit.remark')}</span>
            <textarea rows={2} value={draft.remark} onChange={(event) => update({ remark: event.target.value })} />
          </label>
        </fieldset>
      </form>
    </CredentialDialog>
  );
}
