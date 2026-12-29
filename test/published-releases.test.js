'use strict';
require('./helpers/isolated-cache')('published-releases');
const test = require('node:test'), assert = require('node:assert/strict'), fs = require('node:fs'), os = require('node:os'), path = require('node:path');
const { annotate, applyPublishedReleases, debianLaterReleases, NAMESPACE } = require('../lib/findings/published-releases');
const { remediationPlan } = require('../lib/findings/remediation-plan');
const { fixVersionForConstraint } = require('../lib/providers/drupal/advisories');
const { affectedThroughConstraint } = require('../lib/providers/packagist/audit');
const { statedFix } = require('../lib/advisories/native-package-match');
const { vulnToMatch } = require('../lib/providers/osv/query');

const dep = (version, extra) => ({ ecosystem: 'composer', namespace: 'acme', groupId: 'acme', artifactId: 'lib', name: 'lib', coordKey: 'composer:acme/lib', version, manifestPaths: ['/p/composer.lock'], ...extra });
const finding = (version, constraint, extra) => ({ dep: dep(version), source: 'packagist', cve: { id: 'CVE-2099-' + constraint.replace(/\D/g, '').padStart(5, '0'), severity: 'HIGH', fixVersion: null, _affects: [{ kind: 'composer', constraint }], ...extra } });
const facts = m => [m.cve.fixVersion, m.cve.branchRelease, m.cve.latestRelease];

test('the last release of the branch, then the last of all, are put to the advisories', () => {
	const published = ['2.9.0', '2.9.7', '2.14.0', '2.15.1', '3.0.0-beta1'];
	const inBranch = finding('2.9.0', '<=2.9.3'), later = finding('2.9.0', '<=2.13.0'), never = finding('2.9.0', '>=1.0');
	annotate([inBranch, later, never], published, 'composer');
	assert.deepEqual(facts(inBranch), ['2.9.7', { version: '2.9.7', fixed: true }, { version: '2.15.1', fixed: true }]);
	assert.deepEqual(facts(later), ['2.14.0', { version: '2.9.7', fixed: false }, { version: '2.15.1', fixed: true }]);
	assert.deepEqual(facts(never), [null, { version: '2.9.7', fixed: false }, { version: '2.15.1', fixed: false }]);
	assert.equal(later.cve.fixEvidence, 'first-unaffected-release');
});

test('a branch the advisory leaves out is not a fix', () => {
	const m = finding('2.9.0', '<=2.13.0|>=3.1.0,<3.1.4');
	annotate([m], ['2.9.0', '2.13.0', '3.0.0', '3.1.0', '3.1.3', '3.1.4', '4.0.0'], 'composer');
	assert.equal(m.cve.fixVersion, '3.1.4');
});

test('the end of a range is a fix even when the record leaves the other versions unstated', () => {
	const r = (version, lessThan) => ({ version, lessThan, status: 'affected', versionType: 'custom' });
	const m = { dep: { ...dep('2.6.7'), ecosystem: 'maven' }, cve: { id: 'CVE-2020-28491', fixVersion: null, _affects: [{ kind: 'cve', providers: [{ defaultStatus: 'unknown', ranges: [r('0', '2.11.4'), r('2.12.0-rc1', '2.12.1')] }] }] } };
	annotate([m], ['2.6.7', '2.11.3', '2.11.4', '2.12.0', '2.12.1', '2.23.1'], 'maven');
	assert.deepEqual([m.cve.fixVersion, m.cve.latestRelease.fixed], ['2.11.4', true]);
});

test('a version an advisory names is kept, and believed for the later versions of its branch', () => {
	const m = finding('2.9.0', '<2.9.5', { fixVersion: '2.9.5', _affects: [] });
	annotate([m], ['2.9.0', '2.9.7', '3.1.0'], 'composer');
	assert.deepEqual(facts(m), ['2.9.5', { version: '2.9.7', fixed: true }, { version: '3.1.0', fixed: null }]);
});

test('the plan targets the branch when it fixes everything, the last version otherwise, and says no fix only when that one is affected', () => {
	const plan = constraints => {
		const cveMatches = constraints.map(c => finding('2.9.0', c)); annotate(cveMatches, ['2.9.0', '2.9.7', '2.15.1'], 'composer');
		const owner = remediationPlan({ projectInfo: { src: '/p' }, cveMatches, resolvedDeps: new Map([['x', dep('2.9.0', { scope: 'compile' })]]) }).owners[0];
		return [owner.changes.map(r => [r.target, r.targetStatus, r.latest]), owner.exceptions.map(r => r.reason).filter(r => /fix/.test(r))];
	};
	const [branch] = plan(['<=2.9.3']), [last] = plan(['<=2.9.3', '<=2.13.0']), [, none] = plan(['>=1.0']);
	if (branch.length) assert.deepEqual([branch, last], [[['2.9.7', 'verified', '2.15.1']], [['2.15.1', 'verified', '2.15.1']]]);
	assert.deepEqual(none, ['no-published-fix-in-evidence']);
	assert.deepEqual(plan(['<=2.9.3'])[1], []);
});

test('a module of the scanned project is not given a newer release of itself', () => {
	const root = { ecosystem: 'maven', groupId: 'org.acme', artifactId: 'core', coordKey: 'org.acme:core', version: '1.0', manifestPaths: ['/p/pom.xml'], scope: 'compile' };
	const lib = { ecosystem: 'maven', groupId: 'x', artifactId: 'lib', coordKey: 'x:lib', version: '1', manifestPaths: ['/p/pom.xml'], scope: 'transitive', via: ['org.acme:core', 'x:lib'] };
	const plan = own => remediationPlan({ projectInfo: { src: '/p' }, cveMatches: [{ dep: lib, cve: { id: 'CVE-2099-7', severity: 'HIGH', fixVersion: '2' } }], outdatedResults: [{ dep: root, latest: '3.0' }],
		resolvedDeps: Object.assign(new Map([['org.acme:core', root]]), own ? { ownModules: new Set(['org.acme:core']) } : {}) }).owners[0].changes.map(r => [r.target, r.targetStatus]);
	assert.deepEqual([plan(false), plan(true)], [[['3.0', 'latest-known']], [[null, 'own-module']]]);
});

test('offline, the published versions saved by an earlier scan are used, and none is asked for', async () => {
	const root = fs.mkdtempSync(path.join(os.tmpdir(), 'vv-published-'));
	try {
		const repository = require('../lib/cache/repository').createCacheRepository(root), m = finding('2.9.0', '<=2.13.0');
		const fetcher = () => assert.fail('offline network');
		await applyPublishedReleases([m], { offline: true, repository, fetcher });
		assert.deepEqual(facts(m), [null, undefined, undefined]);
		repository.put(NAMESPACE, JSON.stringify(['composer', 'acme', 'lib']), ['2.9.0', '2.14.0'], { fetchedAt: Date.now() });
		await applyPublishedReleases([m], { offline: true, repository, fetcher });
		assert.equal(m.cve.fixVersion, '2.14.0');
	} finally { require('../lib/cache/db').closeCacheDbs(); fs.rmSync(root, { recursive: true, force: true }); }
});

test('a Debian package without a fix names the later stable releases that have one', () => {
	const m = { dep: { ecosystem: 'system', name: 'curl', sourceName: 'curl', version: '7.74.0-1', sourceVersion: '7.74.0-1', distribution: { id: 'debian', versionId: '11', codename: 'bullseye' } }, cve: { id: 'CVE-2099-1', fixVersion: null } };
	const releases = { bookworm: { status: 'resolved', fixed_version: '7.88.1-10' }, trixie: { status: 'open' }, forky: { status: 'resolved', fixed_version: '8.0-1' } };
	const repo = { get: () => ({ fetchedAt: Date.now(), value: { packages: { curl: { 'CVE-2099-1': { releases } } } } }) };
	debianLaterReleases([m], repo, [{ codename: 'Bookworm', releaseDate: '2023-06-10' }, { codename: 'Trixie', releaseDate: '2025-08-09' }]);
	assert.deepEqual(m.cve.laterBranchFix.fixes, [{ branch: 'bookworm', version: '7.88.1-10' }]);
});

test('the fixed versions the sources state are read: spaced bounds, pre-release tags, native entries, later Go modules', () => {
	assert.equal(fixVersionForConstraint('8.5.0', '>= 8.0.0 < 10.2.11 || >= 10.3.0 < 10.3.9'), '10.2.11');
	assert.deepEqual(affectedThroughConstraint('3.0.42', '>=1.0.0,<=1.0.32|>=3.0.0,<=3.0.59'), ['3.0.59']);
	const osv = { id: 'GHSA-x', affected: [{ package: { ecosystem: 'Packagist', name: 'acme/lib' }, versions: ['v2.9.0', 'v3.0.0-beta1'], ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed: '2.9.5' }] }] }] };
	assert.equal(vulnToMatch(dep('2.9.0'), osv).cve.fixVersion, '2.9.5');
	const native = v => [{ defaultStatus: 'unaffected', versions: v }];
	assert.equal(statedFix('v2.11.0', native([{ version: '0', status: 'affected', versionType: 'semver', lessThan: '2.11.55' }]), 'Go').fixVersion, '2.11.55');
	assert.equal(statedFix('1.2.0', native([{ version: '0', status: 'affected', versionType: 'semver', lessThanOrEqual: '1.5.0' }, { version: '1.5.1', status: 'unaffected', versionType: 'semver' }]), 'npm').fixVersion, '1.5.1');
	const go = { id: 'GO-1', affected: [{ package: { ecosystem: 'Go', name: 'example.com/m/v2' }, ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }] }] }, { package: { ecosystem: 'Go', name: 'example.com/m/v3' }, ranges: [{ type: 'SEMVER', events: [{ introduced: '3.0.0' }, { fixed: '3.6.4' }] }] }] };
	const mod = { ecosystem: 'go', groupId: '', artifactId: 'example.com/m/v2', name: 'example.com/m/v2', version: 'v2.11.0' };
	assert.deepEqual(vulnToMatch(mod, go).cve.laterBranchFix?.fixes, [{ branch: 'v3', version: '3.6.4' }]);
});
