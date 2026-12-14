import assert from 'node:assert/strict';
import test from 'node:test';
import {
  credentialOAuthPage, openCredentialProviderOAuth, openCredentialVault, takeCredentialVaultRequest,
} from './credentialVaultNavigation';

test('provider navigation maps the supported vault identifiers to account pages', () => {
  for (const [platform, page] of [
    ['antigravity', 'overview'], ['claude', 'claude'], ['github-copilot', 'github-copilot'],
    ['zed', 'zed'], ['windsurf', 'windsurf'], ['kiro', 'kiro'], ['cursor', 'cursor'],
  ]) assert.equal(credentialOAuthPage(platform), page);
  for (const platform of ['codex', 'codex_api_service', 'unknown', '__proto__']) {
    assert.equal(credentialOAuthPage(platform), null);
  }
});

test('the 2FA shortcut survives navigation to a Codex page that has not mounted', (t) => {
  const window = new EventTarget();
  t.mock.method(window, 'dispatchEvent');
  Object.defineProperty(globalThis, 'window', { configurable: true, value: window });
  t.after(() => Reflect.deleteProperty(globalThis, 'window'));
  const events: Array<[string, string | undefined]> = [];
  for (const name of ['app-request-navigate', 'codex:open-builtin-page', 'credential-vault:open-provider-oauth']) {
    window.addEventListener(name, (event) => events.push([event.type, (event as CustomEvent<string>).detail]));
  }
  openCredentialVault();
  assert.deepEqual(events.splice(0), [['app-request-navigate', 'codex'], ['codex:open-builtin-page', 'credentials']]);
  assert.equal(takeCredentialVaultRequest(), true);
  assert.equal(takeCredentialVaultRequest(), false);
  openCredentialProviderOAuth('claude');
  assert.deepEqual(events, [['app-request-navigate', 'claude'], ['credential-vault:open-provider-oauth', undefined]]);
});
