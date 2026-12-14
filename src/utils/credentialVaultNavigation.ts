import { useEffect } from 'react';
import type { Page } from '../types/navigation';
import { isPlatformAvailable, PLATFORM_PAGE_MAP, type PlatformId } from '../types/platform';

const OPEN_PROVIDER_OAUTH_EVENT = 'credential-vault:open-provider-oauth';
const OPEN_CODEX_PAGE_EVENT = 'codex:open-builtin-page';
const OAUTH_ENTRY_PAGES: ReadonlySet<Page> = new Set(['overview', 'claude', 'github-copilot', 'zed', 'windsurf', 'kiro', 'cursor']);
let pendingOAuthPage: Page | null = null;
let pendingVault = false;

export function credentialOAuthPage(platform: string): Page | null {
  const id = (platform === 'claude' ? 'claude_manager' : platform) as PlatformId;
  if (!Object.prototype.hasOwnProperty.call(PLATFORM_PAGE_MAP, id) || !isPlatformAvailable(id)) return null;
  const page = PLATFORM_PAGE_MAP[id];
  return page === 'codex' || page === 'codex-api-service' ? null : page;
}

export function openCredentialProviderOAuth(platform: string) {
  const page = credentialOAuthPage(platform);
  if (!page) return;
  pendingOAuthPage = OAUTH_ENTRY_PAGES.has(page) ? page : null;
  window.dispatchEvent(new CustomEvent<Page>('app-request-navigate', { detail: page }));
  window.dispatchEvent(new Event(OPEN_PROVIDER_OAUTH_EVENT));
}

export function useCredentialProviderOAuth(page: Page, open: () => void) {
  useEffect(() => {
    const consume = () => {
      if (pendingOAuthPage !== page) return;
      pendingOAuthPage = null;
      open();
    };
    window.addEventListener(OPEN_PROVIDER_OAUTH_EVENT, consume);
    consume();
    return () => window.removeEventListener(OPEN_PROVIDER_OAUTH_EVENT, consume);
  }, [page, open]);
}

export function openCredentialVault() {
  pendingVault = true;
  window.dispatchEvent(new CustomEvent<Page>('app-request-navigate', { detail: 'codex' }));
  window.dispatchEvent(new CustomEvent(OPEN_CODEX_PAGE_EVENT, { detail: 'credentials' }));
}

export function takeCredentialVaultRequest() {
  const requested = pendingVault;
  pendingVault = false;
  return requested;
}
