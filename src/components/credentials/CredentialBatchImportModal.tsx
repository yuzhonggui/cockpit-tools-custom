import { useEffect, useId, useRef, useState, type ChangeEvent, type FormEvent } from 'react';
import { useTranslation } from 'react-i18next';
import { FileText, Upload } from 'lucide-react';
import type { CredentialBatchImportOptions, CredentialBatchImportResult } from '../../types/credentialVault';
import { getCodexAccountGroups, type CodexAccountGroup } from '../../services/codexAccountGroupService';
import { ModalErrorMessage } from '../ModalErrorMessage';
import { CredentialDialog } from './CredentialDialog';
import { CREDENTIAL_PLATFORMS, credentialError } from './credentialVaultModel';

export function CredentialBatchImportModal({ initialPlatform, onImport, onClose }: {
  initialPlatform: string;
  onImport: (platform: string, rawText: string, options: CredentialBatchImportOptions) => Promise<CredentialBatchImportResult>;
  onClose: () => void;
}) {
  const { t } = useTranslation();
  const formId = useId();
  const file = useRef<HTMLInputElement>(null);
  const operation = useRef(false);
  const [platform, setPlatform] = useState(initialPlatform);
  const [rawText, setRawText] = useState('');
  const [groups, setGroups] = useState<CodexAccountGroup[]>([]);
  const [groupChoice, setGroupChoice] = useState('__none__');
  const [newGroup, setNewGroup] = useState('');
  const [autoRelogin, setAutoRelogin] = useState(false);
  const [fileName, setFileName] = useState('');
  const [result, setResult] = useState<CredentialBatchImportResult | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (platform !== 'codex') return;
    let alive = true;
    void getCodexAccountGroups().then((items) => { if (alive) setGroups(items); }).catch(() => {
      if (alive) { setGroups([]); setError(t('credentialVault.import.groupLoadFailed')); }
    });
    return () => { alive = false; };
  }, [platform, t]);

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
    if (platform === 'codex' && groupChoice === '__new__' && !newGroup.trim()) {
      setError(t('credentialVault.import.groupNameRequired'));
      return;
    }
    operation.current = true;
    setBusy(true);
    setError(null);
    setResult(null);
    try {
      const selected = groupChoice === '__new__' ? newGroup.trim() : groups.find((g) => g.id === groupChoice)?.name ?? '';
      const summary = await onImport(platform, rawText, {
        targetGroupName: platform === 'codex' && selected ? selected : undefined,
        autoRelogin: platform === 'codex' && autoRelogin,
      });
      setResult(summary);
      if (!summary.errors.length) {
        setRawText('');
        setFileName('');
      }
      setGroupChoice('__none__');
      setNewGroup('');
      setAutoRelogin(false);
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
          {platform === 'codex' && <>
            <label>
              <span>{t('credentialVault.import.targetGroup')}</span>
              <select value={groupChoice} onChange={(event) => { setGroupChoice(event.target.value); setResult(null); }}>
                <option value="__none__">{t('credentialVault.import.noGroup')}</option>
                {groups.map((group) => <option key={group.id} value={group.id}>{group.name}</option>)}
                <option value="__new__">{t('credentialVault.import.newGroup')}</option>
              </select>
            </label>
            {groupChoice === '__new__' && <label>
              <span>{t('credentialVault.import.groupName')}</span>
              <input value={newGroup} maxLength={80} spellCheck={false} placeholder={t('credentialVault.import.groupNamePlaceholder')}
                onChange={(event) => setNewGroup(event.target.value)} />
            </label>}
            <label className="credential-checkbox-label">
              <input type="checkbox" checked={autoRelogin} onChange={(event) => setAutoRelogin(event.target.checked)} />
              {t('credentialVault.import.autoRelogin')}
            </label>
          </>}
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
