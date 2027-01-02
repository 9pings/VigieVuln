'use strict';
const test = require('node:test'), assert = require('node:assert/strict');
const { platformFit, upstreamVerdict } = require('../lib/advisories/upstream-range');

const target = { os: 'linux', arch: 'x86_64' };

test('"all" and "any" beside another system\'s name quantify that system', () => {
	for (const text of ['Windows', 'All Windows versions', 'Any Windows', 'Windows (all architectures)', 'All Windows platforms', 'macOS (any)'])
		assert.equal(platformFit([text], target), 'incompatible', text);
	for (const text of ['All', 'any', 'All platforms', 'All other OSes', 'Linux', 'Windows, Linux', 'All Unix, Windows', 'macOS and all Linux'])
		assert.equal(platformFit([text], target), 'compatible', text);
	assert.equal(platformFit(['All Windows versions', 'Linux'], target), 'compatible');
});

test('a text that speaks of every platform or of an exception beside another system decides nothing', () => {
	for (const text of ['All platforms except Windows', 'All except macOS', 'Windows and all others', 'All platforms, including Windows'])
		assert.equal(platformFit([text], target), 'unresolved', text);
});

test('a Windows-only range does not decide for a Linux package', () => {
	const record = platforms => ({ cveMetadata: { cveId: 'CVE-2026-99995', state: 'PUBLISHED' }, containers: { cna: { affected: [{ vendor: 'acme', product: 'widget',
		defaultStatus: 'unaffected', platforms, versions: [{ version: '1.0.0', lessThan: '2.0.0', status: 'affected', versionType: 'semver' }] }] } } });
	assert.equal(upstreamVerdict(record(['All Windows versions']), 'widget', '1.5.0', target).verdict, false);
	assert.equal(upstreamVerdict(record(['All platforms']), 'widget', '1.5.0', target).verdict, true);
});
