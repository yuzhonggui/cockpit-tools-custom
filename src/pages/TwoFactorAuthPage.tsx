import { useTranslation } from 'react-i18next';
import { KeyRound } from 'lucide-react';
import { openCredentialVault } from '../utils/credentialVaultNavigation';
import './TwoFactorAuthPage.css';
import { MfaVaultManager } from '../components/MfaVaultManager';

export function TwoFactorAuthPage() {
  const { t } = useTranslation();

  return (
    <main className="main-content two-factor-query-page" aria-label={t('twoFactorAuth.pageTitle')}>
      <div className="two-factor-credential-shortcut">
        <button type="button" className="btn btn-secondary" onClick={openCredentialVault}>
          <KeyRound size={15} />{t('credentialVault.openFromMfa')}
        </button>
      </div>
      <MfaVaultManager />
    </main>
  );
}
