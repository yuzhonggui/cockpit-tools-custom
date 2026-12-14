import { useId, useRef, useState, type ChangeEvent, type FormEvent } from 'react';
import { useTranslation } from 'react-i18next';
import { FileText, Upload } from 'lucide-react';
import type { CredentialBatchImportResult } from '../../types/credentialVault';
import { ModalErrorMessage } from '../ModalErrorMessage';
import { CredentialDialog } from './CredentialDialog';
import { CREDENTIAL_PLATFORMS, credentialError } from './credentialVaultModel';

export function CredentialBatchImportModal({ initialPlatform, onImport, onClose }: {
  initialPlatform: string;
  onImport: (platform: string, rawText: string) => Promise<CredentialBatchImportResult>;
  onClose: () => void;
}) {
  const { t } = useTranslation();
  const formId = useId();
  const file = useRef<HTMLInputElement>(null);
  const operation = useRef(false);
  const [platform, setPlatform] = useState(initialPlatform);
  const [rawText, setRawText] = useState('');
  const [fileName, setFileName] = useState('');
  const [result, setResult] = useState<CredentialBatchImportResult | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function readFile(event: ChangeEvent<HTMLInputElement>) {
    const selected = event.target.files?.[0];
    event.target.value = '';
    if (!selected || operation.current) return;
    setError(null);
    if (!selected.name.toLowerCase().endsWith('.txt')) {
      setError(t('credentialVault.import.fileType'));
      return;
    }
    operation.current = true;
    setBusy(true);
    try {
      setRawText(await selected.text());
      setFileName(selected.name);
      setResult(null);
    } catch {
      setError(t('credentialVault.import.fileFailed'));
    } finally {
      operation.current = false;
      setBusy(false);
    }
  }

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!rawText.trim() || operation.current) return;
    operation.current = true;
    setBusy(true);
    setError(null);
    setResult(null);
    try {
      const summary = await onImport(platform, rawText);
      setResult(summary);
      if (!summary.errors.length) {
        setRawText('');
        setFileName('');
      }
    } catch (failure) {
      setError(credentialError(t, failure, 'credentialVault.error.import'));
    } finally {
      operation.current = false;
      setBusy(false);
    }
  }

  return (
    <CredentialDialog title={t('credentialVault.import.title')} busy={busy} onClose={onClose}
      footer={<>
        <button type="button" className="btn btn-secondary" disabled={busy} onClick={onClose}>
          {t(result ? 'common.close' : 'common.cancel')}
        </button>
        <button type="submit" form={formId} className="btn btn-primary" disabled={busy || !rawText.trim()}>
          <Upload size={15} />{t(busy ? 'credentialVault.working' : 'credentialVault.import.submit')}
        </button>
      </>}>
      <ModalErrorMessage message={error} />
      <form id={formId} className="credential-form" onSubmit={(event) => void submit(event)}>
        <fieldset disabled={busy} className="credential-fields">
          <label>
            <span>{t('credentialVault.platform')}</span>
            <select value={platform} onChange={(event) => { setPlatform(event.target.value); setResult(null); }}>
              {CREDENTIAL_PLATFORMS.map(([id, label]) => <option key={id} value={id}>{label}</option>)}
              {!CREDENTIAL_PLATFORMS.some(([id]) => id === platform) && <option>{platform}</option>}
            </select>
          </label>
          <label>
            <span>{t('credentialVault.import.input')}</span>
            <textarea rows={7} className="credential-import-input" value={rawText} spellCheck={false}
              placeholder={t('credentialVault.import.example')}
              onChange={(event) => { setRawText(event.target.value); setResult(null); }} />
            <small>{t('credentialVault.import.formats')}</small>
          </label>
          <div className="credential-toolbar">
            <input ref={file} type="file" accept=".txt,text/plain" hidden onChange={(event) => void readFile(event)} />
            <button type="button" className="btn btn-secondary credential-action" onClick={() => file.current?.click()}>
              <FileText size={15} />{t('credentialVault.import.file')}
            </button>
            {fileName && <span className="credential-filename">{fileName}</span>}
          </div>
        </fieldset>
      </form>
      {result && <>
        <div className="credential-import-results" role="status">
          <span>{t('credentialVault.import.added', { count: result.imported })}</span>
          <span>{t('credentialVault.import.updated', { count: result.updated })}</span>
          <span>{t('credentialVault.import.skipped', { count: result.skipped })}</span>
        </div>
        {result.errors.length > 0 && <div className="credential-import-errors">
          <strong>{t('credentialVault.import.errors', { count: result.errors.length })}</strong>
          <ul>
            {result.errors.map(({ line, reason }) => <li key={line}>
              {t('credentialVault.import.lineError', { line, reason: credentialError(t, reason, 'credentialVault.error.importRow') })}
            </li>)}
          </ul>
        </div>}
      </>}
    </CredentialDialog>
  );
}
