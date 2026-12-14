'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs'), os = require('node:os'), path = require('node:path');
const { readOval } = require('../lib/providers/azurelinux/oval');
const { assessAzureLinuxOval, release } = require('../lib/providers/azurelinux/assess');
const { importSystemAdvisories, assessSystemInventory } = require('../lib/system-inventory/advisories');

// Excerpts of Microsoft's files of 2026-12-14 (github.com/microsoft/AzureLinuxVulnerabilityData):
// definitions, tests, objects and states copied unchanged.
const fixture = name => fs.readFileSync(path.join(__dirname, 'fixtures', 'azurelinux', name));
const MARINER2 = fixture('cbl-mariner-2.0-excerpt.oval.xml'), AZL3 = fixture('azurelinux-3.0-excerpt.oval.xml');
function cache(t) {
	const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vv-azurelinux-'));
	t.after(() => { require('../lib/cache/db').closeCacheDbs(); fs.rmSync(dir, { recursive: true, force: true }); });
	return dir;
}
const rpm = (name, version, extra = {}) => ({ name, version, manager: 'rpm', ecosystem: 'system', provenance: 'installed', sourceName: name, sourceVersion: version, architecture: 'x86_64', ...extra });
const DISTRIBUTION = { id: 'mariner', versionId: '2.0', name: 'CBL-Mariner/Linux' };
// Records of the OSV "Azure Linux" archive for the same release, as published (details shortened).
const osv = (id, published, cve, name, fixed) => ({ schema_version: '1.7.5', id, published, modified: '2026-04-21T04:24:25.423393Z', upstream: [cve],
	summary: `${cve} affecting package ${name} for versions less than ${fixed}`, details: '…',
	affected: [{ package: { name, ecosystem: 'Azure Linux:2', purl: `pkg:rpm/azure-linux/${name}` }, ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed }] }],
		database_specific: { source: `https://github.com/microsoft/AzureLinuxVulnerabilityData/blob/main/osv/${id}.json` } }] });
const OSV = [osv('AZL-27632', '2023-07-18T14:15:11Z', 'CVE-2021-32256', 'gcc', '11.2.0-9'), osv('AZL-63851', '2025-06-09T20:15:27Z', 'CVE-2025-5918', 'libarchive', '3.6.1-7'),
	osv('AZL-31332', '2023-10-10T14:15:10Z', 'CVE-2023-44487', 'nghttp2', ' 1.57.0-1')];

test('an OVAL file yields, per package, the CVEs and the versions they affect', () => {
	const data = readOval(MARINER2);
	assert.equal(data.timestamp, '2026-05-06T13:07:20.548723963Z');
	assert.deepEqual([data.count, data.notApplicable], [8, 1], 'syslinux CVE-2022-3857 is stated "Not Applicable"');
	assert.deepEqual(Object.keys(data.packages).sort(), ['gcc', 'kubernetes', 'libarchive', 'ncurses', 'nghttp2', 'pesign']);
	assert.deepEqual(data.packages.libarchive.map(s => [s.def, s.cve, s.patchable, s.criteria, s.severity, s.date]), [
		['79884', 'CVE-2026-4111', true, [['<', '0:3.6.1-9.cm2']], 'HIGH', '2026-03-18'],
		['63851', 'CVE-2025-5918', true, [['<', '0:3.6.1-7.cm2']], 'LOW', '2025-10-03']]);
	// "0: 1.57.0-1.cm2" in the file: the stray space is not part of the version.
	assert.deepEqual(data.packages.nghttp2.map(s => [s.cve, s.criteria]), [['CVE-2026-27135', [['<', '0:1.57.0-3.cm2']]], ['CVE-2023-44487', [['<', '0:1.57.0-1.cm2']]]]);
	assert.deepEqual(data.packages.kubernetes[0].criteria, [['<', '0:1.28.4-25.cm2'], ['>', '0:0.0.0.cm2']]);
	assert.deepEqual([data.packages.pesign[0].patchable, data.packages.pesign[0].criteria], [false, [['<=', '0:0.112-32.cm2']]]);
	assert.throws(() => readOval(Buffer.from('<html>not oval</html>')), /not an OVAL file/);
});

test('CBL-Mariner 2.0: the fixes Microsoft states in its OVAL file and not in its OSV records are reported', async t => {
	const cacheDir = cache(t);
	await importSystemAdvisories(OSV, { cacheDir, distribution: DISTRIBUTION, complete: true });
	const inventory = { distribution: DISTRIBUTION, packages: [rpm('libarchive', '3.6.1-7.cm2'), rpm('ncurses-libs', '6.4-3.cm2', { sourceName: 'ncurses' }),
		rpm('nghttp2', '1.57.0-2.cm2'), rpm('libgcc', '11.2.0-8.cm2', { sourceName: 'gcc' }), rpm('kubernetes-client', '1.28.4-24.cm2', { sourceName: 'kubernetes' }),
		rpm('pesign', '0.112-32.cm2'), rpm('syslinux', '6.04-10.cm2'), rpm('ncurses-libs', '6.4-3.el9', { sourceName: 'ncurses' })] };
	// What the OSV records say: gcc's CVE-2021-32256 only (libarchive and nghttp2 are past their fixes).
	const confirmedMatches = (await assessSystemInventory(inventory, { cacheDir, offline: true })).matches;
	assert.deepEqual(confirmedMatches.map(m => [m.dep.name, m.cve.id, m.cve.upstream]), [['libgcc', 'AZL-27632', ['CVE-2021-32256']]]);

	let calls = 0;
	const fetcher = async url => { calls++; assert.equal(String(url), 'https://raw.githubusercontent.com/microsoft/AzureLinuxVulnerabilityData/main/cbl-mariner-2.0-oval.xml'); return new Response(MARINER2); };
	const result = await assessAzureLinuxOval(inventory, { cacheDir, fetcher, confirmedMatches });
	assert.deepEqual(result.matches.map(m => [m.dep.name, m.dep.version, m.cve.id, m.cve.fixVersion, m.cve.severity]), [
		['libarchive', '3.6.1-7.cm2', 'CVE-2026-4111', '3.6.1-9.cm2', 'HIGH'],
		['ncurses-libs', '6.4-3.cm2', 'CVE-2025-69720', '6.4-4.cm2', 'CRITICAL'],
		['nghttp2', '1.57.0-2.cm2', 'CVE-2026-27135', '1.57.0-3.cm2', 'HIGH'],
		['kubernetes-client', '1.28.4-24.cm2', 'CVE-2025-58190', '1.28.4-25.cm2', 'MEDIUM'],
		// No patch is available: affected up to the current version, no fix to name.
		['pesign', '0.112-32.cm2', 'CVE-2022-3560', null, 'MEDIUM']]);
	assert.deepEqual(result.matches.map(m => m.cve.distributionStatus || null).filter(Boolean), [{ source: 'Microsoft', release: 'CBL-Mariner 2.0', state: 'No patch available' }]);
	const libarchive = result.matches[0];
	assert.deepEqual([libarchive.source, libarchive.cve.sourceAdvisoryId, libarchive.cve.distributionAdvisory, libarchive.cve.published, libarchive.cve.osvRefs[0].url], ['azurelinux-oval',
		'CBL-Mariner 2.0 OVAL definition 79884', { source: 'Microsoft', release: 'CBL-Mariner 2.0' }, '2026-03-18', 'https://github.com/microsoft/AzureLinuxVulnerabilityData/blob/main/cbl-mariner-2.0-oval.xml']);
	const coverage = result.coverage[0];
	assert.deepEqual([coverage.source, coverage.execution, coverage.result, coverage.release, coverage.count, coverage.skipped, coverage.alreadyReported, coverage.advisories, coverage.published],
		['azurelinux-oval', 'completed', 'affected', 'CBL-Mariner 2.0', 7, 1, 1, 8, '2026-05-06T13:07:20.548723963Z'], 'a package built elsewhere is skipped; gcc CVE-2021-32256 is not reported twice');
	assert.deepEqual(result.warnings, []);

	// Cached for a day and replayed offline; absent data is a stated gap, a failed download too.
	await assessAzureLinuxOval(inventory, { cacheDir, fetcher, confirmedMatches }); assert.equal(calls, 1);
	const offline = await assessAzureLinuxOval(inventory, { cacheDir, offline: true, confirmedMatches, fetcher: () => { throw Error('network used'); } });
	assert.equal(offline.matches.length, 5);
	const missing = await assessAzureLinuxOval(inventory, { cacheDir: cache(t), offline: true });
	assert.deepEqual([missing.coverage[0].execution, missing.coverage[0].result, missing.matches.length], ['not-run', 'indeterminate', 0]);
	const failed = await assessAzureLinuxOval(inventory, { cacheDir: cache(t), fetcher: async () => new Response('', { status: 503 }) });
	assert.equal(failed.coverage[0].execution, 'failed'); assert.match(failed.warnings[0].message, /Azure Linux OVAL: Azure Linux OVAL HTTP 503/);
});

test('the "0:" of every OVAL bound states no epoch: krb5 1:1.19.4-4.cm2 is earlier than "0:1.19.4-5.cm2"', async t => {
	// Three krb5 definitions of the 2.0 file, unchanged. packages.microsoft.com publishes 1.19.4-1 and -2 at
	// epoch 0, then 1.21.3-1 and -2, then 1.19.4-3, -4 and -5 at epoch 1 only; the changelog of
	// 1:1.19.4-5.cm2 reads "Patch for CVE-2025-24528".
	const KRB5 = fixture('cbl-mariner-2.0-krb5.oval.xml');
	assert.deepEqual(readOval(KRB5).packages.krb5.map(s => [s.cve, s.criteria]), [['CVE-2025-24528', [['<', '0:1.19.4-5.cm2']]], ['CVE-2025-3576', [['<', '0:1.19.4-4.cm2']]], ['CVE-2022-42898', [['<', '0:1.19.4-1.cm2']]]]);
	const inventory = { distribution: DISTRIBUTION, packages: [rpm('krb5', '1:1.19.4-4.cm2'), rpm('krb5', '1:1.19.4-5.cm2'), rpm('krb5-devel', '1.19.4-2.cm2', { sourceName: 'krb5' })] };
	const result = await assessAzureLinuxOval(inventory, { cacheDir: cache(t), fetcher: async () => new Response(KRB5) });
	assert.deepEqual(result.matches.map(m => [m.dep.name, m.dep.version, m.cve.id, m.cve.fixVersion]), [
		['krb5', '1:1.19.4-4.cm2', 'CVE-2025-24528', '1.19.4-5.cm2'],
		['krb5-devel', '1.19.4-2.cm2', 'CVE-2025-24528', '1.19.4-5.cm2'], ['krb5-devel', '1.19.4-2.cm2', 'CVE-2025-3576', '1.19.4-4.cm2']]);
	assert.deepEqual([result.coverage[0].result, result.coverage[0].unknown, result.warnings], ['affected', undefined, []]);
});

// AZL-75348 and definition 75348 of the 2.0 file, unchanged: the OSV record states openssl affected up to
// 1.1.1k-38 with no fix, the OVAL file fixed in 1.1.1k-38.cm2, whose changelog lists "Ensure ASN1 types are
// checked before use in s_client, PKCS12, and PKCS7". Trivy reports 1.1.1k-36.cm2 fixed in 1.1.1k-38.cm2.
const OPENSSL = fixture('cbl-mariner-2.0-openssl.oval.xml');
const OPENSSL_RECORDS = [{ schema_version: '1.7.5', id: 'AZL-75348', published: '2026-01-27T16:16:35Z', modified: '2026-04-21T04:38:54.530701Z', upstream: ['CVE-2026-22796'],
	summary: 'CVE-2026-22796 affecting package openssl 1.1.1k-38', affected: [{ package: { name: 'openssl', ecosystem: 'Azure Linux:2', purl: 'pkg:rpm/azure-linux/openssl' },
		ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { last_affected: '1.1.1k-38' }] }] }] }];
const OPENSSL_REASON = "Microsoft's OVAL definition 75348 states the fix in 1.1.1k-38.cm2; the OSV record's last affected bound (AZL-75348, 1.1.1k-38) is older than that statement.";

test('a CVE the OSV records state unfixed takes the fix the OVAL file names; a build the file states fixed is withdrawn and observed', async t => {
	const inventory = { distribution: DISTRIBUTION, packages: [rpm('openssl-libs', '1.1.1k-36.cm2', { sourceName: 'openssl' }), rpm('openssl', '1.1.1k-38.cm2')] };
	const confirmedMatches = (await assessSystemInventory(inventory, { records: OPENSSL_RECORDS, complete: true })).matches;
	assert.deepEqual(confirmedMatches.map(m => [m.dep.version, m.cve.fixVersion, m.cve.distributionStatus?.state, m.cve.lastAffected]),
		[['1.1.1k-36.cm2', null, 'No patch available', '1.1.1k-38'], ['1.1.1k-38.cm2', null, 'No patch available', '1.1.1k-38']]);
	const result = await assessAzureLinuxOval(inventory, { cacheDir: cache(t), fetcher: async () => new Response(OPENSSL), confirmedMatches });
	assert.deepEqual(result.matches, []);
	// 1.1.1k-36.cm2 stays affected and names the fix; 1.1.1k-38.cm2 is the fixing build: its finding is withdrawn.
	assert.deepEqual([confirmedMatches[0].cve.fixVersion, confirmedMatches[0].cve.distributionStatus, confirmedMatches[0].cve.osvRefs.map(r => r.url)],
		['1.1.1k-38.cm2', undefined, ['https://github.com/microsoft/AzureLinuxVulnerabilityData/blob/main/cbl-mariner-2.0-oval.xml']]);
	assert.deepEqual(result.withdrawn, [confirmedMatches[1]]);
	assert.deepEqual(result.observations.map(o => [o.dep.name, o.dep.version, o.cveId, o.source, o.status, o.reason, o.evidence]), [['openssl', '1.1.1k-38.cm2', 'CVE-2026-22796', 'azurelinux-oval', 'fixed', OPENSSL_REASON,
		{ release: 'CBL-Mariner 2.0', definition: '75348', fixedIn: '1.1.1k-38.cm2', osvRecord: 'AZL-75348', lastAffected: '1.1.1k-38' }]]);
	assert.deepEqual([result.coverage[0].alreadyReported, result.coverage[0].fixesCompleted, result.coverage[0].withdrawn], [2, 1, 1]);
	// Without a definition for the package, the OSV verdict and its status stand.
	const kept = (await assessSystemInventory(inventory, { records: OPENSSL_RECORDS, complete: true })).matches;
	const none = await assessAzureLinuxOval(inventory, { cacheDir: cache(t), fetcher: async () => new Response(MARINER2), confirmedMatches: kept });
	assert.deepEqual([none.withdrawn, kept.map(m => m.cve.distributionStatus?.state)], [[], ['No patch available', 'No patch available']]);
	// Nor with a definition that cannot be evaluated: golang CVE-2022-41717, AZL-79004 "last_affected 1.25.7-1"
	// against definition 34750 "less than 0:1.17.13-2,1.18.8-2,1.21.6-1.azl3".
	const golang = { distribution: { id: 'azurelinux', versionId: '3.0' }, packages: [rpm('golang', '1.25.7-1.azl3')] };
	const records = [{ schema_version: '1.7.5', id: 'AZL-79004', published: '2022-12-08T20:15:10Z', modified: '2026-04-21T04:34:34.827146Z', upstream: ['CVE-2022-41717'],
		summary: 'CVE-2022-41717 affecting package golang 1.25.7-1', affected: [{ package: { name: 'golang', ecosystem: 'Azure Linux:3', purl: 'pkg:rpm/azure-linux/golang' },
			ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { last_affected: '1.25.7-1' }] }] }] }];
	const stated = (await assessSystemInventory(golang, { records, complete: true })).matches;
	const unread = await assessAzureLinuxOval(golang, { cacheDir: cache(t), fetcher: async () => new Response(AZL3), confirmedMatches: stated });
	assert.deepEqual([unread.withdrawn, unread.observations, stated.map(m => m.cve.distributionStatus?.state)], [[], [], ['No patch available']]);
});

test('in a system scan, a finding Microsoft\'s OVAL file states fixed leaves the findings and stays as an observation', async t => {
	const cacheDir = cache(t);
	await importSystemAdvisories(OPENSSL_RECORDS, { cacheDir, distribution: DISTRIBUTION, complete: true });
	const packages = [rpm('openssl', '1.1.1k-38.cm2'), rpm('openssl-libs', '1.1.1k-36.cm2', { sourceName: 'openssl' })].map(p => ({ ...p, manifestPath: '/var/lib/rpm/rpmdb.sqlite' }));
	await assessAzureLinuxOval({ distribution: DISTRIBUTION, packages }, { cacheDir, fetcher: async () => new Response(OPENSSL) });
	const { assessInventories, systemDep } = require('../lib/artifacts/scan');
	const target = { id: 'img', kind: 'rootfs', metadata: {}, distribution: DISTRIBUTION, packages, deps: packages.map(p => systemDep(p, 'img', DISTRIBUTION)), coverage: [], warnings: [] };
	const result = await assessInventories([target], { cacheDir, offline: true, disableCveProject: true, disableGcve: true, enrich: [] });
	assert.deepEqual(result.cveMatches.map(m => [m.dep.name, m.dep.version, m.cve.id, m.cve.fixVersion, m.source]), [['openssl-libs', '1.1.1k-36.cm2', 'AZL-75348', '1.1.1k-38.cm2', 'osv']]);
	assert.deepEqual(result.artifacts[0].advisoryObservations.map(o => [o.dep.name, o.dep.version, o.cveId, o.status, o.reason]), [['openssl', '1.1.1k-38.cm2', 'CVE-2026-22796', 'fixed', OPENSSL_REASON]]);
});

test('a bound that cannot be compared leaves the version undetermined, never clean', async t => {
	const inventory = { distribution: { id: 'azurelinux', versionId: '3.0' }, packages: [rpm('golang', '1.21.6-1.azl3'), rpm('libarchive', '3.7.7-4.azl3'), rpm('bsdtar', '3.7.7-4.azl3', { sourceName: 'libarchive' })] };
	const result = await assessAzureLinuxOval(inventory, { cacheDir: cache(t), fetcher: async url => { assert.match(String(url), /\/azurelinux-3\.0-oval\.xml$/); return new Response(AZL3); } });
	assert.deepEqual(result.matches.map(m => [m.dep.name, m.cve.id, m.cve.fixVersion, m.cve.distributionAdvisory.release]), [
		['libarchive', 'CVE-2026-4111', '3.7.7-5.azl3', 'Azure Linux 3.0'], ['bsdtar', 'CVE-2026-4111', '3.7.7-5.azl3', 'Azure Linux 3.0']]);
	// golang CVE-2022-41717: "less than 0:1.17.13-2,1.18.8-2,1.21.6-1.azl3" names three versions in one bound.
	assert.deepEqual(result.warnings.map(w => [w.type, w.source, w.items.map(i => i.id)]), [['advisory-evidence', 'azurelinux-oval', ['CVE-2022-41717 · golang@1.21.6-1.azl3']]]);
	assert.deepEqual([result.coverage[0].result, result.coverage[0].unknown], ['indeterminate', 1]);
});

test('which releases Microsoft OVAL files describe, and how they are requested', async t => {
	assert.deepEqual(['1.0', '2.0', '2.0.20240301'].map(versionId => release({ id: 'mariner', versionId })?.name), ['CBL-Mariner 1.0', 'CBL-Mariner 2.0', 'CBL-Mariner 2.0']);
	assert.equal(release({ id: 'azurelinux', versionId: '3.0' }).name, 'Azure Linux 3.0');
	for (const other of [{ id: 'rocky', versionId: '9.9' }, { id: 'mariner' }, { id: 'photon', versionId: '5.0' }]) assert.equal(release(other), null);
	const four = await assessAzureLinuxOval({ distribution: { id: 'azurelinux', versionId: '4.0' }, packages: [rpm('bash', '5.2-1.azl4')] }, { cacheDir: cache(t), fetcher: () => { throw Error('network used'); } });
	assert.deepEqual([four.coverage[0].execution, four.coverage[0].reason], ['not-applicable', 'Microsoft publishes no OVAL data for Azure Linux 4.0.']);
	const { adapters } = require('../lib/system-inventory/distribution-sources');
	const adapter = adapters.find(a => a.id === 'azurelinux-oval');
	assert.deepEqual([adapter.supports(DISTRIBUTION), adapter.supports({ id: 'rocky', versionId: '9.9' }), adapter.operatorRegion], [true, false, 'us']);
	const { validateResource } = require('../lib/cache/resource/validate');
	assert.deepEqual(validateResource({ provider: 'azurelinux', type: 'oval', params: { release: '3.0' } }).params, { release: '3.0' });
	assert.throws(() => validateResource({ provider: 'azurelinux', type: 'oval', params: { release: '../x' } }), /one of/);
	assert.throws(() => require('../lib/providers/azurelinux').build('oval', { release: 'toString' }), /invalid Azure Linux OVAL request/);
});

test('in a system scan, the OVAL statements complete the OSV records and count as a second advisory source', async t => {
	const cacheDir = cache(t);
	await importSystemAdvisories(OSV, { cacheDir, distribution: DISTRIBUTION, complete: true });
	const packages = [rpm('libarchive', '3.6.1-7.cm2'), rpm('libgcc', '11.2.0-8.cm2', { sourceName: 'gcc' })].map(p => ({ ...p, manifestPath: '/var/lib/rpm/rpmdb.sqlite' }));
	await assessAzureLinuxOval({ distribution: DISTRIBUTION, packages }, { cacheDir, fetcher: async () => new Response(MARINER2) });
	const { assessInventories, systemDep } = require('../lib/artifacts/scan');
	const target = { id: 'img', kind: 'rootfs', metadata: {}, distribution: DISTRIBUTION, packages, deps: packages.map(p => systemDep(p, 'img', DISTRIBUTION)), coverage: [], warnings: [] };
	const result = await assessInventories([target], { cacheDir, offline: true, disableCveProject: true, disableGcve: true, enrich: [] });
	assert.deepEqual(result.cveMatches.map(m => [m.dep.name, m.cve.id, m.source]).sort(), [['libarchive', 'CVE-2026-4111', 'azurelinux-oval'], ['libgcc', 'AZL-27632', 'osv']]);
	assert.equal(result.warnings.some(w => w.code === 'package-advisory-coverage'), false);
});
