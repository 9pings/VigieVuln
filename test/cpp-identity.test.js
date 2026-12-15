'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { makeSourceDependency, repositoryQuery, coverageWarning, purl } = require('../lib/codecs/cpp/identity');
const { canonicalRepository } = require('../lib/providers/osv/repository-identity');
const base = { name: 'zlib', format: 'meson-wrap', manifestPath: '/project/subprojects/zlib.wrap', repository: 'https://github.com/madler/zlib.git', tag: 'v1.2.11' };

test('exact declared source identity is separate from assessment and occurrence', () => {
	const dep = makeSourceDependency(base);
	assert.equal(dep.provenance, 'declared');
	assert.equal(dep.packageMetadata.cpp.assessment.status, 'not-assessed');
	assert.equal(dep.packageMetadata.cpp.repository, 'https://github.com/madler/zlib');
	assert.equal(repositoryQuery(dep).kind, 'repository-tag');
	assert.notEqual(dep.coordKey, makeSourceDependency({ ...base, manifestPath: '/other/zlib.wrap' }).coordKey);
	assert.notEqual(purl(dep), purl(makeSourceDependency({ ...base, repository: 'https://github.com/fork/zlib' })));
	assert.deepEqual(dep.versionRelations, { 'v1.2.11': ['unknown'] });
});

test('weak, patched and conflicting identities remain inventory, with no candidate lane', () => {
	for (const input of [{ repository: null }, { tag: null }, { modifications: { patch: 'overlay' } }, { commit: 'a'.repeat(40) }]) {
		const dep = makeSourceDependency({ ...base, ...input });
		assert.equal(repositoryQuery(dep), null);
		assert.equal(dep.packageMetadata.cpp.assessment.status, 'not-matchable');
		// An identity the declaration does not establish is a limit, stated and never clean.
		assert.equal(require('../lib/scan/reliability').warningKind(coverageWarning(dep)), 'limit');
	}
});

test('repository normalization preserves forks and path case, rejects credentials and escapes', () => {
	assert.notEqual(canonicalRepository('https://github.com/a/lib'), canonicalRepository('https://github.com/b/lib'));
	assert.notEqual(canonicalRepository('https://example.org/A/lib'), canonicalRepository('https://example.org/a/lib'));
	for (const url of ['file:///etc/passwd', '../lib', 'git@example.org:lib', 'https://user:secret@example.org/lib', 'https://example.org/a/../lib', 'https://example.org/%2e/lib', 'https://example.org/lib?token=x']) assert.equal(canonicalRepository(url), null);
});
