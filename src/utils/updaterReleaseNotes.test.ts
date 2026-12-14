import assert from 'node:assert/strict';
import test from 'node:test';
import { resolveUpdaterDownloadUrl } from './updaterReleaseNotes';

test('official release URLs survive missing or invalid repository overrides', () => {
  const base = 'https://github.com/jlcodes99/cockpit-tools/releases';
  for (const repo of ['', 'owner', '-bad/repo', 'a--b/repo', 'org/..', 'org/.', 'org/a/b',
    'org/a?b', 'org/a#b', 'https://example.org/a', 'a'.repeat(40) + '/b', 'a/' + 'b'.repeat(101)]) {
    assert.equal(resolveUpdaterDownloadUrl('', undefined, repo), base + '/latest');
    assert.equal(resolveUpdaterDownloadUrl(' 1.6.0/a ', undefined, repo), base + '/tag/v1.6.0%2Fa');
  }
});

test('custom links prefer the published tag and never guess the run number', () => {
  const repo = 'my-org/My.tools_custom';
  const releases = 'https://github.com/' + repo + '/releases';
  const html_url = releases + '/tag/v1.6.0-custom.42';
  for (const version of ['', '1.6.0']) {
    assert.equal(resolveUpdaterDownloadUrl(version, {}, repo), releases + '/latest');
    assert.equal(resolveUpdaterDownloadUrl(version, { html_url, url: 'installer' }, repo), html_url);
  }
});
