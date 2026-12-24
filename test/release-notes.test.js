const { test } = require('node:test');
const assert = require('node:assert/strict');
const { releaseNotes } = require('../scripts/release-notes');

test('release notes include only the exact tagged section including subsections', () => {
  const history = '# Changelog\r\n\r\n## [1.1.0] — Unreleased\r\n\r\n### Added\r\n- New\r\n\r\n## [1.0.1] — old\r\n- Old\r\n\r\n# Predecessor\r\n- Legacy';
  assert.equal(releaseNotes(history, '1.1.0'), '### Added\n- New\n');
});

test('release notes fail closed for missing, duplicate, empty or invalid versions', () => {
  for (const [history, version] of [['## [1.0.0]\n- old', '1.1.0'], ['## [1.1.0]\n- a\n## [1.1.0]\n- b', '1.1.0'], ['## [1.1.0]\n\n## [1.0.0]', '1.1.0'], ['## [1.1.0]', '1.1.0.*']])
    assert.throws(() => releaseNotes(history, version));
});

test('a section that opens with "### Summary" is published as its summary, with links to all changes and the migration notes', () => {
  const history = '# Changelog\n\n## [1.6.0] — 2026-12-24\n\n### Summary\n\n- **Short**: one line.\n\n### All changes\n\n- Long detail.\n\n## [1.5.1] — old\n- Old';
  assert.equal(releaseNotes(history, '1.6.0', 'https://github.com/9pings/VigieVuln'),
    '- **Short**: one line.\n\nAll changes: [CHANGELOG.md](https://github.com/9pings/VigieVuln/blob/1.6.0/CHANGELOG.md#160--2026-12-24) · Upgrading: [MIGRATION.md](https://github.com/9pings/VigieVuln/blob/1.6.0/docs/MIGRATION.md) · Downloads and checksums: below.\n');
  assert.equal(releaseNotes(history, '1.6.0'), '- **Short**: one line.\n');
  assert.throws(() => releaseNotes('## [1.6.0]\n### Summary\n\n### All changes\n- x', '1.6.0'), /summary is empty/);
});

test('the repository address comes from package.json', () => {
  const { repositoryUrl } = require('../scripts/release-notes');
  assert.equal(repositoryUrl({ repository: { type: 'git', url: 'git+https://github.com/9pings/VigieVuln.git' } }), 'https://github.com/9pings/VigieVuln');
  assert.equal(repositoryUrl({ repository: 'https://example.org/x.git' }), null);
});
