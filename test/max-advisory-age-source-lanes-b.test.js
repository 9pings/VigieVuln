'use strict';
// --max-advisory-age bounds the saved data of the CVE list (local list, native records, relay rows), of
// GCVE, of the NVD product consultations and of endoflife.date as every other saved answer: offline or
// as the fallback of a failed refresh, data older than the bound is not used (as if nothing were saved,
// and the lane says why); online, data within its TTL but older than the bound is asked again. Offline, the lane's
// statement is a limit carrying `savedData` (folded into the scan's one freshness warning).
const root = require('./helpers/isolated-cache')('max-age-lanes-b');
const {test, afterEach} = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const policy = require('../lib/cache/policy');
const download = require('../lib/providers/cveproject/download');
const records = require('../lib/advisories/product-records');
const {catalog} = require('../lib/artifacts/product-catalog');
const {openAdvisoryStore} = require('../lib/advisories/store');
const native = require('../lib/advisories/native');
const {matchNativePackages} = require('../lib/advisories/native-package-match');
const {makeDepRecord} = require('../lib/inventory/dep-record');

// No lookup leaves the machine: a lane that uses the global fetch fails at once.
globalThis.fetch = async () => { throw Error('network'); };
const HOUR = 3600000, DAY = 24 * HOUR, realNow = Date.now;
let shift = 0;
Date.now = () => realNow() + shift;
const BOUND = {maxAgeMs: HOUR}, TOO_OLD = /older than --max-advisory-age/;
// Offline, a refusal is a limit with its saved data: source, state 'too-old' and the date of what was refused.
function offlineRefusal(item, source) {
	assert.equal(item.kind, 'limit');
	assert.equal(item.savedData?.source, source);
	assert.equal(item.savedData.state, 'too-old');
	assert.ok(Math.abs(item.savedData.fetchedAt - realNow()) < 120000, 'the date of the refused data');
	return true;
}
afterEach(() => { shift = 0; policy.setRefreshPolicy({}); });

let serial = 0;
const dir = () => fs.mkdtempSync(path.join(root, `c${++serial}-`));
const log4j = (() => {
	const raw = JSON.parse(fs.readFileSync(path.join(__dirname, 'fixtures/cve-samples/cve-with-packagename.json'), 'utf8'));
	raw.cveMetadata.state = 'PUBLISHED'; raw.cveMetadata.dateUpdated = '2025-01-01T00:00:00Z';
	return raw;
})();
const mavenDep = makeDepRecord({ecosystem: 'maven', namespace: 'org.apache.logging.log4j', name: 'log4j-core', version: '2.14.1'});
const mavenDeps = new Map([[mavenDep.coordKey, mavenDep]]);
const goRecord = require('./fixtures/cve-native-go/CVE-2026-85595.json');
const goDep = {ecosystem: 'go', name: 'github.com/traefik/traefik/v2', version: 'v2.11.0', coordKey: 'main', artifactTargetId: 'image'};
const goDeps = new Map([['main', goDep]]);
const npmRecord = {cveMetadata: {cveId: 'CVE-2026-93751', state: 'PUBLISHED', dateUpdated: '2026-09-24T14:23:10.183Z'}, containers: {cna: {descriptions: [{lang: 'en', value: 'test'}],
	affected: [{vendor: 'garycourt', product: 'uri-js', packageURL: 'pkg:npm/uri-js', defaultStatus: 'unaffected', versions: [{version: '0', status: 'affected', versionType: 'semver', lessThanOrEqual: '4.4.1'}]}]}}};
const npmDep = makeDepRecord({ecosystem: 'npm', name: 'uri-js', version: '4.4.1'});

// A full local CVE list built from records, in `cacheDir`.
async function localList(cacheDir, raws) {
	const corpus = dir();
	for (const raw of raws) fs.writeFileSync(path.join(corpus, raw.cveMetadata.cveId + '.json'), JSON.stringify(raw));
	await download.buildCveIndex(corpus, {cacheDir, fullArchive: true, releaseTag: 'fixture'});
}

// ---- CVE list: the local list -----------------------------------------------------------------------------------

test('CVE list: offline, a local list older than --max-advisory-age is not used', async () => {
	const cacheDir = dir();
	await localList(cacheDir, [log4j]);
	shift = 300 * DAY;
	assert.equal((await download.ensureCveIndex({cacheDir, offline: true})).meta.releaseTag, 'fixture', 'without a bound, the saved list is read offline');
	policy.setRefreshPolicy(BOUND);
	await assert.rejects(download.ensureCveIndex({cacheDir, offline: true}), error => TOO_OLD.test(error.message) && offlineRefusal(error, 'cveproject'));
});

test('CVE list: online, a list within its TTL but older than --max-advisory-age is downloaded again, and a failed download is no fallback', async () => {
	const cacheDir = dir();
	await localList(cacheDir, [log4j]);
	shift = 2 * DAY;
	assert.equal(download.isCveIndexFresh(30 * 24, cacheDir), true);
	assert.equal((await download.ensureCveIndex({cacheDir, ttlMs: 30 * DAY})).meta.releaseTag, 'fixture', 'within its TTL, the list is used without asking');
	policy.setRefreshPolicy(BOUND);
	assert.equal(download.isCveIndexFresh(30 * 24, cacheDir), false, 'a TTL longer than the bound kept the list');
	await assert.rejects(download.ensureCveIndex({cacheDir, ttlMs: 30 * DAY}), /network|HTTP|fetch/);
});

test('CVE list Maven lane: offline or after a failed refresh, an old list and old records are no answer, and the lane says why', async () => {
	// The Maven lane reads the default cache directory: the isolated root.
	await localList(root, [log4j]);
	const scanner = require('../lib/codecs/maven.codec').nativeScanners.find(s => s.kind === 'cve');
	shift = 300 * DAY;
	const offline = await scanner.scan(mavenDeps, {offline: true});
	assert.ok(offline.matches.some(m => m.cve.id === 'CVE-2021-44228'), 'without a bound, the saved list is read offline');
	assert.ok(Math.abs(offline.meta.fetchedAt - realNow()) < 120000, 'the lane gives the date of the data it read');
	policy.setRefreshPolicy(BOUND);
	await assert.rejects(scanner.scan(mavenDeps, {offline: true}), error => TOO_OLD.test(error.message) && offlineRefusal(error, 'cveproject'));
	await assert.rejects(scanner.scan(mavenDeps, {queryTtlMs: 365 * DAY}), error => TOO_OLD.test(error.message) && !error.savedData,
		'a failed refresh fell back to data older than the bound (online, it stays a failure)');
});

test('CVE list: native and projected records older than --max-advisory-age are not matched', async () => {
	const store = openAdvisoryStore({cacheDir: dir()});
	try {
		const at = Date.now();
		store.commit({records: [native.cveEnvelope(log4j, {fetchedAt: at}), native.cveEnvelope(goRecord, {fetchedAt: at}), native.cveEnvelope(npmRecord, {fetchedAt: at}),
			native.projectedCveEnvelope(download.extractMavenRelevantCve(log4j), at)]});
		shift = 300 * DAY;
		const npm = new Map([[npmDep.coordKey, npmDep]]);
		assert.equal(native.matchCveStore(mavenDeps, store).matches.length, 1);
		assert.equal(matchNativePackages(goDeps, store, {sources: ['cveproject']}).matches.length, 1);
		assert.equal(native.matchNativeNpmCves(npm, store).matches.length, 1);
		policy.setRefreshPolicy(BOUND);
		assert.equal(native.matchCveStore(mavenDeps, store).matches.length, 0);
		assert.equal(matchNativePackages(goDeps, store, {sources: ['cveproject']}).matches.length, 0);
		assert.equal(native.matchNativeNpmCves(npm, store).matches.length, 0);
		shift = 0;
		assert.equal(matchNativePackages(goDeps, store, {sources: ['cveproject']}).matches.length, 1, 'a record within the bound is matched');
	} finally { store.close(); }
});

test('CVE list: the native source preparation reports saved records older than --max-advisory-age as missing, and asks again online', async () => {
	const {prepareNativeSources} = require('../lib/advisories/native-source-prepare');
	const cacheDir = dir(), store = openAdvisoryStore({cacheDir});
	try {
		store.commit({records: [native.cveEnvelope(goRecord, {fetchedAt: Date.now()})], coverages: [{source: 'cveproject', ecosystem: '*', fetchedAt: Date.now(), complete: true}]});
		shift = 300 * DAY;
		const before = (await prepareNativeSources(goDeps, {cacheDir, store, offline: true, nativeSources: ['cveproject']})).coverage[0];
		assert.equal(before.issue, null, 'offline without a bound, the saved records are read');
		policy.setRefreshPolicy(BOUND);
		const offline = (await prepareNativeSources(goDeps, {cacheDir, store, offline: true, nativeSources: ['cveproject']})).coverage[0];
		assert.equal(offline.issue, 'missing-source');
		assert.match(offline.reason, TOO_OLD);
		offlineRefusal(offline, 'cveproject');
		let asked = 0;
		const failing = {cveproject: async () => { asked++; throw Error('HTTP 503'); }};
		const online = await prepareNativeSources(goDeps, {cacheDir, store, nativeSources: ['cveproject'], advisoryQueryTtlMs: 365 * DAY, nativeSourceAdapters: failing});
		assert.equal(asked, 1, 'a TTL longer than the bound kept the saved records');
		assert.equal(online.coverage[0].status, 'missing', 'a failed refresh fell back to records older than the bound');
		assert.match(online.coverage[0].reason, TOO_OLD);
		assert.equal(online.coverage[0].savedData, undefined, 'online, a failed refresh stays what it is');
	} finally { store.close(); }
});

test('CVE list: the package and npm relays ask again for consultations older than --max-advisory-age', async () => {
	const {refreshPackageCves} = require('../lib/providers/cveproject/packages-proxy');
	const {refreshNpmCves} = require('../lib/providers/cveproject/npm-proxy');
	const store = openAdvisoryStore({cacheDir: dir()});
	try {
		const answer = (records, at = Date.now()) => Response.json({records, complete: true, scope: 'explicit-package-identities'}, {headers: {'x-fad-proxy-fetched-at': new Date(at).toISOString()}});
		const npm = new Map([[npmDep.coordKey, npmDep]]);
		await refreshPackageCves(goDeps, store, {getResource: async () => answer([goRecord])});
		await refreshNpmCves(npm, store, {getResource: async () => answer([npmRecord])});
		shift = 2 * DAY;
		const never = async () => { throw Error('asked'); };
		assert.equal((await refreshPackageCves(goDeps, store, {ttlMs: 30 * DAY, getResource: never})).requested, 0);
		assert.equal((await refreshNpmCves(npm, store, {ttlMs: 30 * DAY, getResource: never})).requested, 0);
		policy.setRefreshPolicy(BOUND);
		await assert.rejects(refreshPackageCves(goDeps, store, {ttlMs: 30 * DAY, getResource: never}), /asked/);
		await assert.rejects(refreshNpmCves(npm, store, {ttlMs: 30 * DAY, getResource: never}), /asked/);
	} finally { store.close(); }
});

test('CVE list: the record metric of a finding is not read from a record older than --max-advisory-age', async () => {
	const cacheDir = dir(), id = 'CVE-2099-20001';
	const store = openAdvisoryStore({cacheDir});
	store.commit({records: [{source: 'cveproject', fetchedAt: Date.now(), document: {dataType: 'CVE_RECORD', cveMetadata: {cveId: id, state: 'PUBLISHED'},
		containers: {cna: {providerMetadata: {shortName: 'X'}, descriptions: [{lang: 'en', value: 'Record.'}], metrics: [{cvssV3_1: {version: '3.1', baseScore: 7.8, baseSeverity: 'HIGH'}}]}}}}]});
	store.close();
	const {completeCveDescriptions} = require('../lib/findings/cve-descriptions');
	const finding = () => ({dep: {ecosystem: 'npm', name: 'x', version: '1'}, source: 'osv', cve: {id, severity: 'UNKNOWN', score: null, description: 'Text.'}});
	shift = 300 * DAY;
	const before = finding();
	await completeCveDescriptions([before], {cacheDir, offline: true, nvd: false, enrich: []});
	assert.equal(before.cve.score, 7.8);
	policy.setRefreshPolicy(BOUND);
	const after = finding();
	await completeCveDescriptions([after], {cacheDir, offline: true, nvd: false, enrich: []});
	assert.equal(after.cve.score, null);
});

// ---- CVE list: the record lane of catalogued products ------------------------------------------------------------

const productFixtures = path.join(__dirname, 'fixtures', 'product-records');
const productRecords = () => fs.readdirSync(productFixtures).map(name => JSON.parse(fs.readFileSync(path.join(productFixtures, name), 'utf8')));

test('CVE record lane: a local list older than --max-advisory-age is missing, with the reason', async () => {
	const cacheDir = dir(), node = catalog.get('node');
	await localList(cacheDir, productRecords());
	shift = 300 * DAY;
	assert.equal(records.localListState(cacheDir, node, {offline: true}).state, 'complete');
	policy.setRefreshPolicy(BOUND);
	for (const offline of [true, false]) {
		const state = records.localListState(cacheDir, node, {offline});
		assert.equal(state.state, 'missing', 'missing: an online scan refreshes it, an offline one reports it as a missing list');
		assert.match(state.reason, TOO_OLD);
		if (offline) offlineRefusal(state, 'cveproject'); else assert.equal(state.savedData, undefined);
	}
});

test('CVE record lane: rows of a relay older than --max-advisory-age are asked again', async () => {
	const {importProductRecordsFromRelay} = require('../lib/providers/cveproject/product-records-proxy');
	const cacheDir = dir(), node = catalog.get('node'), all = productRecords();
	let asked = 0;
	const getResource = async (_provider, _type, params) => {
		asked++;
		const wanted = new Set(params.identities);
		const body = {records: all.filter(raw => [raw.containers.cna, ...(raw.containers.adp || [])].some(c => (c?.affected || []).some(a => records.entryIdentityKeys(a).some(k => wanted.has(k))))), complete: true};
		return new Response(JSON.stringify(body), {headers: {'x-fad-proxy-fetched-at': new Date().toISOString()}});
	};
	await importProductRecordsFromRelay([node], {cacheDir, getResource});
	const first = asked;
	shift = 2 * DAY;
	await importProductRecordsFromRelay([node], {cacheDir, getResource, ttlMs: 30 * DAY});
	assert.equal(asked, first);
	assert.equal(records.localListState(cacheDir, node, {offline: true}).state, 'complete');
	policy.setRefreshPolicy(BOUND);
	assert.equal(records.localListState(cacheDir, node, {offline: true}).state, 'missing');
	await importProductRecordsFromRelay([node], {cacheDir, getResource, ttlMs: 30 * DAY});
	assert.ok(asked > first, 'rows within their TTL but older than the bound were not asked again');
});

// ---- NVD product consultations ------------------------------------------------------------------------------------

test('NVD product consultation: a saved answer older than --max-advisory-age is no answer, offline or after a failed refresh', async () => {
	const {consultProduct} = require('../lib/artifacts/product-advisories');
	const cacheDir = dir(), request = {ns: 'max-age-products', cpe: 'cpe:2.3:a:example:demo:*:*:*:*:*:*:*:*', version: '1.0.0', scheme: null};
	const answer = async () => ({body: {vulnerabilities: []}, observed: () => ({fetchedAt: Date.now(), stale: false})});
	await consultProduct({...request, read: answer}, {cacheDir});
	shift = 300 * DAY;
	assert.ok((await consultProduct({...request, read: answer}, {cacheDir, offline: true})).saved, 'without a bound, the saved answer is read offline');
	policy.setRefreshPolicy(BOUND);
	await assert.rejects(consultProduct({...request, read: answer}, {cacheDir, offline: true}), error => TOO_OLD.test(error.message) && offlineRefusal(error, 'nvd'));
	await assert.rejects(consultProduct({...request, read: async () => { throw Error('HTTP 503'); }}, {cacheDir}),
		error => /HTTP 503/.test(error.message) && TOO_OLD.test(error.message) && !error.savedData);
});

// ---- endoflife.date -----------------------------------------------------------------------------------------------

test('endoflife.date: a saved lifecycle older than --max-advisory-age is not used, offline or after a failed refresh, and is kept', async () => {
	const {fetchEndoflife} = require('../lib/maintenance/outdated');
	const NOW = realNow(), cycles = [{cycle: '5.4', eol: '2020-01-01'}];
	const cache = () => ({meta: {fetchedAt: NOW - 30 * DAY}, entries: {symfony: cycles}, fetchedAt: {symfony: NOW - 30 * DAY}});
	assert.deepEqual(await fetchEndoflife('symfony', cache(), {now: NOW, offline: true}), cycles, 'without a bound, the saved lifecycle is read offline');
	policy.setRefreshPolicy({maxAgeMs: DAY});
	const refused = [];
	const onTooOld = (product, reason) => refused.push([product, reason]);
	assert.equal(await fetchEndoflife('symfony', cache(), {now: NOW, offline: true, onTooOld}), null);
	const failing = cache();
	assert.equal(await fetchEndoflife('symfony', failing, {now: NOW, onTooOld, fetcher: async () => { throw Error('ENETUNREACH'); }}), null);
	assert.deepEqual(failing.entries.symfony, cycles, 'the saved lifecycle is kept for a run that may use it');
	assert.equal(refused.length, 2);
	assert.equal(refused[0][0], 'symfony');
	assert.match(refused[0][1], TOO_OLD);
});

// ---- GCVE ---------------------------------------------------------------------------------------------------------

const gcveRaw = {cveMetadata: {vulnId: 'GCVE-1-max-age', state: 'PUBLISHED', dateUpdated: '2026-01-01T00:00:00Z'}, containers: {cna: {affected: [{packageURL: 'pkg:npm/gcve-test', versions: [{version: '1.0.0', status: 'affected'}]}], x_gcve: [{vulnId: 'GCVE-1-max-age', recordType: 'advisory'}]}}};
const gcveDep = makeDepRecord({ecosystem: 'npm', name: 'gcve-test', version: '1.0.0'});

test('GCVE: native records older than --max-advisory-age are not matched', async () => {
	const {buildGcveIndex} = require('../lib/providers/gcve/local-index');
	const store = openAdvisoryStore({cacheDir: dir()});
	try {
		const index = buildGcveIndex([{gna: 1, sourceUrl: 'https://example.org/feed', collectedAt: new Date().toISOString(), complete: true, records: [gcveRaw]}]);
		await native.importGcveIndex(store, index);
		shift = 300 * DAY;
		const deps = new Map([[gcveDep.coordKey, gcveDep]]);
		assert.equal(native.matchGcveStore(deps, store).matches.length, 1);
		assert.equal(matchNativePackages(deps, store, {sources: ['gcve']}).matches.length, 1);
		policy.setRefreshPolicy(BOUND);
		assert.equal(native.matchGcveStore(deps, store).matches.length, 0);
		assert.equal(matchNativePackages(deps, store, {sources: ['gcve']}).matches.length, 0);
	} finally { store.close(); }
});

test('GCVE: a saved index older than --max-advisory-age is dated and refused, offline', async () => {
	const {buildGcveIndex, writeGcveIndex, gcveIndexDate, gcveTooOld} = require('../lib/providers/gcve/local-index');
	const {updateGcveIndex} = require('../lib/providers/gcve/feed');
	const cacheDir = dir(), file = path.join(cacheDir, 'gcve-data', 'index.json');
	const index = buildGcveIndex([{gna: 1, sourceUrl: 'https://example.org/feed', collectedAt: new Date().toISOString(), complete: true, records: [gcveRaw]}]);
	writeGcveIndex(file, index);
	shift = 300 * DAY;
	assert.ok(Math.abs(gcveIndexDate(index) - realNow()) < 120000);
	assert.equal(gcveTooOld(gcveIndexDate(index)), null, 'without a bound, any date');
	assert.ok((await updateGcveIndex({cacheFile: file, offline: true})).index, 'without a bound, the saved index is read offline');
	policy.setRefreshPolicy(BOUND);
	assert.match(gcveTooOld(gcveIndexDate(index)), TOO_OLD);
	assert.match(gcveTooOld(null), /undated/);
	await assert.rejects(updateGcveIndex({cacheFile: file, offline: true}), error => TOO_OLD.test(error.message) && offlineRefusal(error, 'gcve'));
});
