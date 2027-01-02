'use strict';
// Defects found by the review of the version ordering and of the identifiers' case, each with its smallest input.
const test = require('node:test'), assert = require('node:assert/strict');
const { compareMavenVersions } = require('../lib/codecs/maven/version');
const { annotate } = require('../lib/findings/published-releases');
const { parseVex, applySuppressions } = require('../lib/findings/suppress');
const { refineMatchesWithCpe } = require('../lib/providers/nvd/cpe');
const { platformFit } = require('../lib/advisories/upstream-range');
const { affectedVerdict } = require('../lib/providers/cveproject/version-verdict');
const { vulnVerdict } = require('../lib/providers/osv/db');
const { nugetRegistrationToFindings, fetchRegistration } = require('../lib/codecs/nuget/registry');

const vex = vulnerabilities => parseVex({ product_tree: { full_product_names: [{ product_id: 'P', name: 'lodash', product_identification_helper: { purl: 'pkg:npm/lodash@4.17.20' } }] }, vulnerabilities });
const lodash = () => ({ dep: { ecosystem: 'npm', name: 'lodash', artifactId: 'lodash', version: '4.17.20' }, cve: { id: 'CVE-2021-23337' } });

test('VEX statements that contradict each other clear nothing, whatever the case of the identifier', () => {
	const fixed = { cve: 'cve-2021-23337', product_status: { fixed: ['P'] } };
	assert.equal(applySuppressions([lodash()], vex([fixed])), 1);
	assert.equal(applySuppressions([lodash()], vex([{ cve: 'CVE-2021-23337', product_status: { known_affected: ['P'] } }, fixed])), 0);
	assert.equal(applySuppressions([lodash()], vex([{ cve: '*', product_status: { fixed: ['P'] } }])), 0, 'a wildcard is not a CVE');
});

test('a very long published version is read at once', () => {
	const start = Date.now(), m = { dep: { ecosystem: 'npm', name: 'x', version: '1.0.0' }, cve: {} };
	annotate([m], ['a', 'b', 'c', 'm', 'pr', 'rc'].map(l => `1.0.1-${l}${'1'.repeat(5000)}x`), 'npm');
	assert.ok(Date.now() - start < 1000);
});

test('build metadata and local versions are not prereleases', () => {
	for (const [ecosystem, later, expected] of [['npm', '1.0.1+c1', '1.0.1+c1'], ['cargo', '1.0.1+rc2', '1.0.1+rc2'], ['pypi', '1.0.1+c1', '1.0.1+c1'], ['npm', '1.0.1-rc.1+5', '1.0.0'], ['maven', '1.0.1-c1', '1.0.0']]) {
		const m = { dep: { ecosystem, name: 'x', version: '1.0.0' }, cve: {} };
		annotate([m], ['1.0.0', later], ecosystem);
		assert.equal(m.cve.latestRelease.version, expected, `${ecosystem} ${later}`);
	}
});

test('a Maven version of any depth or length is compared', () => {
	const deep = '1' + '-1'.repeat(10000);
	assert.equal(compareMavenVersions(deep, deep), 0);
	assert.equal(compareMavenVersions(deep, '2'), -1);
	assert.equal(compareMavenVersions('2', deep), 1);
	assert.equal(compareMavenVersions('1', deep), -1);
	const installed = '1.0-20230101123456789012', fixed = '1.0-20230101123456789013';
	const ranges = [{ status: 'affected', version: '0', lessThan: fixed, versionType: 'maven' }];
	assert.equal(affectedVerdict(installed, ranges), true);
	assert.equal(affectedVerdict(fixed, ranges), false);
	const osv = { affected: [{ ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed }] }] }] };
	assert.equal(vulnVerdict(installed, osv, 'Maven'), true);
	assert.equal(vulnVerdict(fixed, osv, 'Maven'), false);
});

test('NVD sets a finding aside only on an order that is established', () => {
	const match = (version, end) => { const m = { dep: { ecosystem: 'npm', groupId: '', artifactId: 'widget', name: 'widget', version }, confidence: 'exact', source: 'CVEProject',
		cve: { id: 'CVE-2026-1', configurations: [{ nodes: [{ operator: 'OR', cpeMatch: [{ vulnerable: true, criteria: 'cpe:2.3:a:widget:widget:*:*:*:*:*:node.js:*:*', versionEndExcluding: end }] }] }] } };
		refineMatchesWithCpe([m], { cpeCoordMap: { byVendorProduct: { 'widget:widget': ['npm:widget'] }, byProduct: {} } }); return !!m.cpeFiltered; };
	assert.equal(match('1.0.0-a', '1.0'), false);
	assert.equal(match('1.0.0-a', '1.0.0.Final'), false);
	assert.equal(match('1.0.0', '1.0'), true);
	assert.equal(match('1.2.3', '1.0.0.1'), true);
});

test('a platform text that leaves this system out, or speaks of all of them, is not misread', () => {
	const fit = text => platformFit([text], { os: 'linux', arch: 'x86_64' });
	assert.equal(fit('All Windows versions'), 'incompatible');
	assert.equal(fit('Windows and all supported platforms'), 'unresolved');
	assert.equal(fit('All operating systems (e.g. Windows)'), 'unresolved');
	assert.equal(fit('All platforms except Linux'), 'unresolved');
	assert.equal(fit('All platforms'), 'compatible');
	assert.equal(fit('Linux'), 'compatible');
});

test('NuGet: same version in another case, unlisted releases, versions that cannot be ordered', async () => {
	const entry = (version, more) => ({ catalogEntry: { version, ...more } });
	const f = nugetRegistrationToFindings({ items: [{ items: [entry('2.0.0-RC.1', { deprecation: { reasons: ['Legacy'] }, licenseExpression: 'GPL-3.0-only' }), entry('2.0.0', { licenseExpression: 'MIT' }), entry('2.1.0', { listed: false })] }] }, { version: '2.0.0-rc.1' });
	assert.equal(f.deprecated.reason, 'Legacy'); assert.equal(f.license, 'GPL-3.0-only'); assert.equal(f.outdated.latest, '2.0.0');
	assert.equal(vulnVerdict('2.0.0-rc.1', { affected: [{ versions: ['2.0.0-RC.1'] }] }, 'NuGet'), true);
	const asked = [], items = Array.from({ length: 20 }, (_, i) => ({ '@id': `https://api.nuget.org/v3/p/${i}.json`, lower: `${i}.0.0`, upper: `${i}.9.0` }));
	const fetcher = async url => { asked.push(String(url)); return Response.json(/service|v3\/index/.test(url) ? { resources: [{ '@type': 'RegistrationsBaseUrl/3.6.0', '@id': 'https://api.nuget.org/v3/registration5-gz-semver2/' }] } : /\/p\//.test(url) ? { items: [] } : { items: structuredClone(items) }); };
	const pages = async version => { asked.length = 0; await fetchRegistration('reviewpkg', { version, fetcher }); return asked.filter(u => /\/p\//.test(u)).length; };
	assert.equal(await pages('unresolved'), 1);
});
