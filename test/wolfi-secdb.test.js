'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs'), os = require('node:os'), path = require('node:path');
const { recordsFromSecdb, identifiers } = require('../lib/providers/wolfi/secdb');
const { scope, syncSystemAdvisories, assessSystemInventory } = require('../lib/system-inventory/advisories');

const SECDB = { reponame: 'wolfi', packages: [
	{ pkg: { name: 'curl', secfixes: { '0': ['CVE-2023-32001', 'GHSA-c6mx-w98j-fgrj'], '8.11.0-r0': ['CVE-2024-9681', 'GHSA-g337-g667-mjvw'], '8.12.0-r0': ['GHSA-aaaa-bbbb-cccc', 'GO-2025-1234'] } } },
	{ pkg: { name: 'zlib', secfixes: { '1.3.1-r1': ['CVE-2023-45853'] } } },
	{ pkg: { name: '../escape', secfixes: { '1.0-r0': ['CVE-2020-0001'] } } },
	{ pkg: { name: 'odd', secfixes: { 'not a version': ['CVE-2020-0002'], '1.0-r0': ['not-an-id'] } } }] };

test('a security database becomes one record per package, vulnerability and fixed version', () => {
	assert.deepEqual(identifiers(['CVE-2024-9681', 'GHSA-G337-g667-mjvw', 'GO-2024-1']), ['CVE-2024-9681'], 'the CVE speaks for its other identifiers');
	assert.deepEqual(identifiers(['GHSA-aaaa-bbbb-cccc', 'GO-2025-1234']), ['GHSA-aaaa-bbbb-cccc', 'GO-2025-1234']);
	const records = recordsFromSecdb(SECDB, 'Wolfi');
	// "0" (never affected) is kept as an empty range, fixed "0", that no version matches.
	assert.deepEqual(records.map(r => [r.affected[0].package.name, r.aliases[0], r.affected[0].ranges[0].events[1].fixed]), [
		['curl', 'CVE-2023-32001', '0'], ['curl', 'CVE-2024-9681', '8.11.0-r0'], ['curl', 'GHSA-aaaa-bbbb-cccc', '8.12.0-r0'], ['curl', 'GO-2025-1234', '8.12.0-r0'], ['zlib', 'CVE-2023-45853', '1.3.1-r1']]);
	assert.throws(() => recordsFromSecdb({ packages: [] }, 'Wolfi'), /holds no fix/);
	assert.throws(() => recordsFromSecdb({}, 'Wolfi'), /invalid security database/);
});

test('Wolfi and Chainguard systems are assessed from their security databases, online then offline', async t => {
	const cacheDir = fs.mkdtempSync(path.join(os.tmpdir(), 'vv-wolfi-'));
	t.after(() => { require('../lib/cache/db').closeCacheDbs(); fs.rmSync(cacheDir, { recursive: true, force: true }); });
	const wolfi = { id: 'wolfi', versionId: '20230201', name: 'Wolfi' };
	assert.deepEqual([scope(wolfi).ecosystem, scope(wolfi).secdb, scope({ id: 'chainguard' }).secdb, scope(wolfi).fixedOnly], ['Wolfi', ['wolfi'], ['chainguard', 'wolfi'], true]);
	const asked = [];
	const fetcher = async url => { asked.push(String(url)); return Response.json(SECDB); };
	const synced = await syncSystemAdvisories(wolfi, { cacheDir, fetcher });
	assert.deepEqual(asked, ['https://packages.wolfi.dev/os/security.json']); assert.equal(synced.complete, true);
	const apk = (name, version, origin) => ({ name, version, manager: 'apk', ecosystem: 'system', sourceName: origin, sourceVersion: version, architecture: 'x86_64' });
	const inventory = { distribution: wolfi, packages: [apk('libcurl-openssl4', '8.10.0-r0', 'curl'), apk('curl', '8.11.0-r0', 'curl'), apk('zlib', '1.3.1-r50', 'zlib')] };
	const result = await assessSystemInventory(inventory, { cacheDir, offline: true });
	assert.deepEqual(result.matches.map(m => [m.dep.name, m.cve.id, m.cve.fixVersion]).sort(), [
		['curl', 'GHSA-aaaa-bbbb-cccc', '8.12.0-r0'], ['curl', 'GO-2025-1234', '8.12.0-r0'],
		['libcurl-openssl4', 'CVE-2024-9681', '8.11.0-r0'], ['libcurl-openssl4', 'GHSA-aaaa-bbbb-cccc', '8.12.0-r0'], ['libcurl-openssl4', 'GO-2025-1234', '8.12.0-r0']]);
	assert.equal(result.coverage[0].status, 'complete');
	await assert.rejects(syncSystemAdvisories(wolfi, { cacheDir, fetcher: async () => new Response('', { status: 503 }) }), /system advisory download failed: wolfi security database HTTP 503/);
});

// Wolfi files later fixes of some software under a renamed package of one release line (openssl-4.0, glibc-2.44):
// the bench's Wolfi image had 22 OpenSSL and 19 glibc CVEs fixed only there (2026-12-24).
const STREAMS = { reponame: 'wolfi', packages: [
	{ pkg: { name: 'openssl', secfixes: { '3.6.3-r0': ['CVE-2026-1001', 'GHSA-aaaa-aaaa-aaaa'] } } },
	{ pkg: { name: 'openssl-4.0', secfixes: { '4.0.1-r0': ['CVE-2026-1001'], '4.0.2-r0': ['CVE-2026-1002', 'GHSA-bbbb-bbbb-bbbb', 'CVE-2026-1003', 'CVE-2026-1004'] } } },
	{ pkg: { name: 'glibc', secfixes: { '0': ['CVE-2026-2009'], '2.42-r6': ['CVE-2026-2008'] } } },
	{ pkg: { name: 'glibc-2.43', secfixes: { '0': ['CVE-2026-2002'], '2.42-r6': ['CVE-2026-2008'], '2.43-r18': ['CVE-2026-2001', 'CVE-2026-2009'] } } },
	{ pkg: { name: 'glibc-2.44', secfixes: { '0': ['CVE-2026-2002'], '2.42-r2': ['CVE-2026-2007'], '2.44-r4': ['CVE-2026-2001', 'CVE-2026-2003'] } } },
	{ pkg: { name: 'glibc-2.45', secfixes: { '2.45-r1': ['CVE-2026-2002'] } } }] };
const cveRecord = (id, vendor, product, versions) => ({ cveMetadata: { cveId: id, state: 'PUBLISHED' }, containers: { cna: { providerMetadata: { shortName: 'test' },
	affected: [{ vendor, product, defaultStatus: 'unaffected', versions }] } } });
const range = (version, lessThan, versionType = 'semver') => ({ version, lessThan, status: 'affected', versionType });

test('a fix Wolfi files only under a renamed package is reported when the CVE record covers the installed upstream version', async t => {
	const cacheDir = fs.mkdtempSync(path.join(os.tmpdir(), 'vv-wolfi-streams-'));
	t.after(() => { require('../lib/cache/db').closeCacheDbs(); fs.rmSync(cacheDir, { recursive: true, force: true }); });
	const wolfi = { id: 'wolfi', versionId: '20230201', name: 'Wolfi' };
	await syncSystemAdvisories(wolfi, { cacheDir, fetcher: async () => Response.json(STREAMS) });
	const store = require('../lib/advisories/store').openAdvisoryStore({ cacheDir }), env = require('../lib/advisories/native').cveEnvelope;
	store.commit({ records: [
		// 3.6.0 inside the OpenSSL range of the 3.6 line: affected.
		cveRecord('CVE-2026-1002', 'OpenSSL', 'OpenSSL', [range('4.0.0', '4.0.2'), range('3.6.0', '3.6.4')]),
		// Only the 4.0 line: 3.6.0 not affected, nothing reported.
		cveRecord('CVE-2026-1003', 'OpenSSL', 'OpenSSL', [range('4.0.0', '4.0.2')]),
		// CVE-2026-1004 has no record: listed as undetermined, never reported.
		// glibc: the CNA names it "glibc" under "The GNU C Library", custom versions; an RPM packaging entry is not read.
		cveRecord('CVE-2026-2001', 'The GNU C Library', 'glibc', [range('2.38', '2.44', 'custom')]),
		cveRecord('CVE-2026-2002', 'The GNU C Library', 'glibc', [range('2.24', '2.46', 'custom')]),
		cveRecord('CVE-2026-2003', 'The GNU C Library', 'glibc', [range('2.0', '*', 'custom')]),
		cveRecord('CVE-2026-2009', 'The GNU C Library', 'glibc', [range('2.0', '*', 'custom')]),
	].map(raw => env(raw, { fetchedAt: Date.now() })) });
	store.close();
	const apk = (name, version, origin) => ({ name, version, manager: 'apk', ecosystem: 'system', sourceName: origin, sourceVersion: version, architecture: 'x86_64' });
	const inventory = { distribution: wolfi, packages: [apk('libcrypto3', '3.6.0-r4', 'openssl'), apk('glibc', '2.42-r4', 'glibc')] };
	const result = await assessSystemInventory(inventory, { cacheDir, offline: true });
	const rows = result.matches.map(m => [m.dep.name, m.cve.id, m.cve.fixVersion, m.cve.distributionStatus?.state || null]).sort((a, b) => (a[0] + a[1]).localeCompare(b[0] + b[1]));
	assert.deepEqual(rows, [
		// CVE-2026-2002 is "0" in two streams although a third fixes it; CVE-2026-2007 is fixed below the installed version;
		// CVE-2026-2008 and CVE-2026-2009 are stated by glibc itself (a fix, "0").
		['glibc', 'CVE-2026-2001', null, 'Fixed in the renamed package glibc-2.43 2.43-r18'],
		['glibc', 'CVE-2026-2003', null, 'Fixed in the renamed package glibc-2.44 2.44-r4'],
		['glibc', 'CVE-2026-2008', '2.42-r6', null],
		['libcrypto3', 'CVE-2026-1001', '3.6.3-r0', null],
		['libcrypto3', 'CVE-2026-1002', null, 'Fixed in the renamed package openssl-4.0 4.0.2-r0']]);
	const renamed = result.matches.find(m => m.cve.id === 'CVE-2026-2001').cve;
	assert.deepEqual(renamed.renamedPackageFix, { origin: 'glibc', fixes: [{ stream: 'glibc-2.43', version: '2.43-r18' }, { stream: 'glibc-2.44', version: '2.44-r4' }] });
	assert.equal(renamed.applicabilityEvidence[0].kind, 'renamed-package-fix');
	const note = result.warnings.find(w => w.reason === 'related-package-fix-undetermined');
	assert.deepEqual(note.items.map(i => i.advisory), ['CVE-2026-1004']);
	assert.match(note.items[0].detail, /renamed package openssl-4\.0 4\.0\.2-r0; the CVE record is not available locally/);
	assert.equal(result.coverage[0].status, 'complete', 'the secdb lane checked the packages; the undetermined fix is a limit of the evidence');
	// Online, a record missing from the local CVE list makes the run refresh the list once (opts.ensureCveList), then read again.
	let refreshed = 0;
	const again = await assessSystemInventory(inventory, { cacheDir, offline: true, ensureCveList: async () => {
		refreshed++;
		const s2 = require('../lib/advisories/store').openAdvisoryStore({ cacheDir });
		s2.commit({ records: [env(cveRecord('CVE-2026-1004', 'OpenSSL', 'OpenSSL Library', [range('3.0.0', '3.6.5')]), { fetchedAt: Date.now() })] });
		s2.close();
	} });
	assert.equal(refreshed, 1);
	assert.ok(again.matches.some(m => m.cve.id === 'CVE-2026-1004' && m.dep.name === 'libcrypto3'));
	assert.equal(again.warnings.find(w => w.reason === 'related-package-fix-undetermined'), undefined);
	// A database saved by an older release (no stream index): the lane cannot run, and says so.
	const repo = require('../lib/cache/repository').createCacheRepository(cacheDir), ns = 'system-osv:Wolfi', snap = repo.getSnapshot(ns);
	const { secdbFormat, streams, ...older } = snap.metadata;
	repo.putSnapshot(ns, { fetchedAt: snap.fetchedAt, complete: true, recordCount: snap.recordCount, metadata: older });
	const old = await assessSystemInventory(inventory, { cacheDir, offline: true });
	assert.ok(!old.matches.some(m => m.cve.renamedPackageFix));
	assert.match(old.warnings.find(w => w.reason === 'distribution-data-format-outdated').message, /predates this release: fixes filed under a renamed package/);
});

// Chainguard publishes in OSV what Wolfi has not fixed; the security database lists fixes only.
test('Chainguard OSV records of unfixed vulnerabilities are reported from their triage state, saved and replayed offline', async t => {
	const cacheDir = fs.mkdtempSync(path.join(os.tmpdir(), 'vv-wolfi-unfixed-'));
	t.after(() => { require('../lib/cache/db').closeCacheDbs(); fs.rmSync(cacheDir, { recursive: true, force: true }); });
	const wolfi = { id: 'wolfi', versionId: '20230201', name: 'Wolfi' };
	await syncSystemAdvisories(wolfi, { cacheDir, fetcher: async () => Response.json({ packages: [
		{ pkg: { name: 'busybox', secfixes: { '0': ['CVE-2026-3005'], '1.37.0-r60': ['CVE-2026-3004'] } } }] }) });
	const entry = (status, arch = 'x86_64', fixed) => ({ package: { ecosystem: 'Wolfi', name: 'busybox', purl: `pkg:apk/wolfi/busybox?arch=${arch}` },
		ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, ...(fixed ? [{ fixed }] : [])] }],
		ecosystem_specific: { components: [{ component_name: 'busybox', latest_event_status: status }] }, database_specific: { source: 'https://advisories.cgr.dev/x.json' } });
	const docs = {
		'CGA-pend-0001': { id: 'CGA-pend-0001', upstream: ['CVE-2026-3001', 'GHSA-pppp-pppp-pppp'], affected: [entry('pending_upstream_fix')] },
		'CGA-plan-0002': { id: 'CGA-plan-0002', upstream: ['CVE-2026-3002'], affected: [entry('fix_not_planned')] },
		'CGA-dete-0003': { id: 'CGA-dete-0003', upstream: ['CVE-2026-3003'], affected: [entry('detection')] },
		// Stated by the security database (a fix, "0"): left to it.
		'CGA-sdb1-0004': { id: 'CGA-sdb1-0004', upstream: ['CVE-2026-3004'], affected: [entry('pending_upstream_fix')] },
		'CGA-sdb2-0005': { id: 'CGA-sdb2-0005', upstream: ['CVE-2026-3005'], affected: [entry('pending_upstream_fix')] },
		// Another architecture, a false positive (fixed "0"), a fixed one.
		'CGA-arm6-0006': { id: 'CGA-arm6-0006', upstream: ['CVE-2026-3006'], affected: [entry('pending_upstream_fix', 'aarch64')] },
		'CGA-fals-0007': { id: 'CGA-fals-0007', upstream: ['CVE-2026-3007'], affected: [entry('false_positive_determination', 'x86_64', '0')] },
		'CGA-true-0008': { id: 'CGA-true-0008', upstream: ['CVE-2026-3008'], affected: [entry('true_positive_determination')] },
	};
	const asked = [];
	const fetcher = async (url, init) => {
		url = String(url); asked.push(url);
		if (url.endsWith('/querybatch')) return Response.json({ results: JSON.parse(init.body).queries.map(q => q.package.ecosystem === 'Wolfi' && q.package.name === 'busybox' ? { vulns: Object.keys(docs).map(id => ({ id })) } : {}) });
		const id = decodeURIComponent(url.split('/').pop());
		return docs[id] ? Response.json(docs[id]) : new Response('', { status: 404 });
	};
	const { assessChainguardUnfixed } = require('../lib/providers/wolfi/unfixed');
	const inventory = { distribution: wolfi, packages: [{ name: 'busybox', version: '1.37.0-r50', manager: 'apk', ecosystem: 'system', sourceName: 'busybox', sourceVersion: '1.37.0-r50', architecture: 'x86_64' }] };
	const consulted = [];
	const online = await assessChainguardUnfixed(inventory, { cacheDir, fetcher, onPackageConsulted: (dep, source) => consulted.push(source) });
	const rows = r => r.matches.map(m => [m.cve.id, m.cve.distributionStatus.state, m.cve.fixVersion]).sort();
	assert.deepEqual(rows(online), [['CVE-2026-3001', 'Pending upstream fix', null], ['CVE-2026-3002', 'Fix not planned', null], ['CVE-2026-3008', 'Affected', null]]);
	assert.equal(online.coverage[0].execution, 'completed');
	assert.deepEqual(consulted, ['chainguard-osv']);
	assert.match(online.warnings.find(w => w.reason === 'chainguard-detection-untriaged').message, /1 vulnerability × package pair\(s\) as detected/);
	assert.ok(asked.some(u => u.endsWith('/querybatch')));
	// Offline: the saved consultation answers, nothing is asked.
	asked.length = 0;
	const offline = await assessChainguardUnfixed(inventory, { cacheDir, offline: true, fetcher });
	assert.deepEqual(rows(offline), rows(online));
	assert.deepEqual(asked, []);
	// Through the distribution sources: one adapter, excluded with -d chainguard-osv.
	const { assessDistributionSources } = require('../lib/system-inventory/distribution-sources');
	const excluded = await assessDistributionSources(inventory, { cacheDir, offline: true, disabledSources: ['chainguard-osv'] });
	assert.equal(excluded.coverage.find(c => c.source === 'chainguard-osv').result, 'not-consulted');
	assert.deepEqual(excluded.matches, []);
});
