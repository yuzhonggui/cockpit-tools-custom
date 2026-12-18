import assert from 'node:assert/strict';
import test from 'node:test';
import type { CredentialRecordSummary, ReloginQueueItem } from '../../types/credentialVault';
import {
  buildCredentialUpsert, filterCredentialRecords, isCredentialEmail, isCredentialTotp,
  needsReloginAction, queueItemControls, totpExpiryMs, type CredentialDraft,
} from './credentialVaultModel';

const record: CredentialRecordSummary = {
  id: 'credential-1', platform: 'codex', email: '  Alice@Example.com ', linkedAccountId: 'account-1',
  hasPassword: true, hasTotp: true, totpSource: 'mfa_vault', codeFetcherConfigured: false,
  targetGroupName: null,
  codeFetcherType: null, remark: 'existing', lastReloginAt: null, lastReloginStatus: null,
  lastReloginError: null, createdAt: 1, updatedAt: 1, accountStatus: 'normal',
  lastCheckStatus: 'normal', lastCheckError: null, lastCheckedAt: null,
};

test('platform, keyword, group, status and completeness filters compose', () => {
  const records = [record, { ...record, id: '2', platform: 'zed' },
    { ...record, id: '3', email: 'bob@example.com', remark: 'Alice', targetGroupName: '工作组' },
    { ...record, id: '4', email: 'carol@example.com', targetGroupName: '工作组', accountStatus: 'banned' as const,
      hasTotp: false, hasPassword: false, lastCheckStatus: 'check_failed' as const }];
  assert.deepEqual(filterCredentialRecords(records, '', ' ALICE ').map(({ id }) => id), ['credential-1', '2', '3']);
  assert.deepEqual(filterCredentialRecords(records, 'codex', ' ALICE ').map(({ id }) => id), ['credential-1', '3']);
  assert.deepEqual(filterCredentialRecords(records, '', 'existing').map(({ id }) => id), ['credential-1', '2', '4']);
  assert.deepEqual(filterCredentialRecords(records, '', '工作组').map(({ id }) => id), ['3', '4']);
  assert.deepEqual(filterCredentialRecords(records, '', '', { group: '工作组', status: 'banned' }).map(({ id }) => id), ['4']);
  assert.deepEqual(filterCredentialRecords(records, '', '', { group: '__ungrouped__', completeness: 'totp' }).map(({ id }) => id), ['credential-1', '2']);
  assert.deepEqual(filterCredentialRecords(records, '', '', { completeness: 'missing_password' }).map(({ id }) => id), ['4']);
  assert.equal(filterCredentialRecords(records, '', '', { completeness: 'no_totp' }).length, 1);
});

test('credential edits omit untouched values and send explicit clears only when requested', () => {
  const draft: CredentialDraft = {
    platform: 'codex', email: record.email, linkedAccountId: 'account-1',
    password: '', clearPassword: false, totpSecret: '', clearTotp: false, remark: 'existing',
  };
  assert.deepEqual(JSON.parse(JSON.stringify(buildCredentialUpsert(draft, record))), {
    id: record.id, platform: 'codex', email: 'Alice@Example.com',
  });
  assert.deepEqual(buildCredentialUpsert({
    ...draft, clearTotp: true, clearPassword: true, linkedAccountId: '', remark: '',
  }, record), {
    id: record.id, platform: 'codex', email: 'Alice@Example.com',
    linkedAccountId: '', password: '', totpSecret: '', remark: '',
  });
  assert.equal(buildCredentialUpsert({ ...draft, password: ' pass ' }, record).password, ' pass ');
  const grouped = { ...record, targetGroupName: 'Old' };
  assert.equal(buildCredentialUpsert(draft, grouped).targetGroupName, undefined);
  assert.equal(buildCredentialUpsert({ ...draft, targetGroupName: ' Work ' }, grouped).targetGroupName, 'Work');
  assert.equal(buildCredentialUpsert({ ...draft, targetGroupName: '' }, grouped).targetGroupName, '');
  assert.equal(buildCredentialUpsert({ ...draft, platform: 'zed', targetGroupName: 'Work' }, grouped).targetGroupName, undefined);
});

test('TOTP validation follows the backend Base32 and URI constraints', () => {
  for (const secret of ['', 'jbsw-y3dp ehpk3pxp', 'MY======',
    'otpauth://totp/Codex?secret=MY&algorithm=SHA512&digits=8&period=60']) {
    assert.equal(isCredentialTotp(secret), true, secret);
  }
  for (const secret of ['MZ', 'A', 'M1', 'MY=MY', 'otpauth://hotp/Codex?secret=MY',
    'otpauth://totp/Codex?secret=MY&secret=MY', 'otpauth://totp/Codex?secret=MY&digits=9',
    'otpauth://totp/Codex?secret=MY&period=0', 'otpauth://totp/Codex?secret=MY&algorithm=MD5']) {
    assert.equal(isCredentialTotp(secret), false, secret);
  }
  assert.equal(isCredentialEmail('alice@example.com'), true);
  assert.equal(isCredentialEmail('alice@example..com'), false);
  assert.equal(totpExpiryMs(17_675, 13), 30_000);
});

test('only the active login owns focus and cancel and pending writebacks stay in the queue', () => {
  const item: ReloginQueueItem = {
    id: 'queue-1', accountId: null, credentialId: 'credential-1', platform: 'codex',
    email: 'alice@example.com', reason: 'manual_trigger', status: 'waiting_manual', manualHint: null, logoutBeforeRelogin: false,
    attempts: 1, maxAttempts: 3, nextRetryAt: null, enqueuedAt: 0, updatedAt: 0, lastError: null,
  };
  assert.deepEqual(queueItemControls(item, item.id), { active: true, removable: false, canGuide: false });
  assert.deepEqual(queueItemControls({ ...item, platform: 'zed' }, null), { active: false, removable: true, canGuide: true });
  assert.equal(queueItemControls({ ...item, status: 'pending_writeback' }, null).removable, false);
  assert.equal(queueItemControls({ ...item, status: 'running' }, item.id).active, true);
  assert.equal(queueItemControls(item, 'different-job').active, false);
  for (const status of ['queued', 'failed', 'paused_no_credential'] as const) {
    assert.equal(needsReloginAction({ ...item, status }), true);
  }
  const logout = { ...item, logoutBeforeRelogin: true, status: 'waiting_logout_all' as const };
  assert.deepEqual(queueItemControls(logout, item.id), { active: true, removable: false, canGuide: false });
  assert.equal(queueItemControls(logout, null).active, false);
  for (const status of ['running', 'waiting_logout_all', 'waiting_manual', 'pending_writeback', 'succeeded'] as const) {
    assert.equal(needsReloginAction({ ...item, status }), false);
  }
});
