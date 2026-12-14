import assert from 'node:assert/strict';
import test from 'node:test';
import en from '../../locales/en-US.json';
import zh from '../../locales/zh-CN.json';

function flatten(object: object, prefix = ''): Record<string, string> {
  return Object.assign({}, ...Object.entries(object).map(([name, value]) => {
    const key = prefix ? `${prefix}.${name}` : name;
    return typeof value === 'string' ? { [key]: value } : flatten(value, key);
  }));
}

test('the English and Chinese vault translations cover the same labels and parameters', () => {
  const chinese = flatten(zh.credentialVault);
  const english = flatten(en.credentialVault);
  assert.deepEqual(Object.keys(english).filter((key) => !/_(one|other)$/.test(key)).sort(), Object.keys(chinese).sort());
  const placeholders = (text: string) => (text.match(/{{\w+}}/g) ?? []).sort();
  for (const key of Object.keys(chinese)) assert.deepEqual(placeholders(english[key]), placeholders(chinese[key]), key);
  assert.equal(zh.codex.credentials.tab, '凭据库');
  assert.equal(en.codex.credentials.tab, 'Credentials');
});
