'use strict';
// --max-advisory-age (now an alias of --max-age) no longer sets aside the saved data of the CVE list (local
// list, native records, relay rows), of GCVE, of the NVD product consultations or of endoflife.date: offline
// or as the fallback of a failed refresh, the saved data is read whatever its age and carries its date, so
// that the verification judges whether the check counts (lib/freshness/verification.js). Online, data within
// a lane's own TTL but past the run's max-age is asked again: its check would not count. Offline, a lane with
// nothing saved still says so (kind 'limit', savedData state 'missing').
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
const BOUND = {maxAgeMs: HOUR};
// The date a lane states for data saved at the start of the test (the clock is then shifted).
const savedNow = at => assert.ok(Math.abs(at - realNow()) < 120000, `the date of the saved data (${at})`);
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

test('CVE list: offline, a local list older than --max-advisory-age is still read, with its date', async () => {
	const cacheDir = dir();
	await localList(cacheDir, [log4j]);
	shift = 300 * DAY;
	assert.equal((await download.ensureCveIndex({cacheDir, offline: true})).meta.releaseTag, 'fixture', 'without a bound, the saved list is read offline');
	policy.setRefreshPolicy(BOUND);
	const list = await download.ensureCveIndex({cacheDir, offline: true});
	assert.equal(list.meta.releaseTag, 'fixture', 'the bound does not set the saved list aside');
	savedNow(download.cveIndexDate(list.meta));
	assert.equal(download.cveIndexTooOld(cacheDir), null);
	await assert.rejects(download.ensureCveIndex({cacheDir: dir(), offline: true}), error => error.kind === 'limit' && error.savedData?.state === 'missing');
});

test('CVE list: online, a list within its TTL but older than --max-advisory-age is downloaded again', async () => {
	const cacheDir = dir();
	await localList(cacheDir, [log4j]);
	shift = 2 * DAY;
	assert.equal(download.isCveIndexFresh(30 * 24, cacheDir), true);
	assert.equal((await download.ensureCveIndex({cacheDir, ttlMs: 30 * DAY})).meta.releaseTag, 'fixture', 'within its TTL, the list is used without asking');
	policy.setRefreshPolicy(BOUND);
	assert.equal(download.isCveIndexFresh(30 * 24, cacheDir), false, 'a TTL longer than the max-age does not keep the list online');
	await assert.rejects(download.ensureCveIndex({cacheDir, ttlMs: 30 * DAY}), /network|HTTP|fetch/, 'the list is downloaded again');
	assert.equal((await download.ensureCveIndex({cacheDir, offline: true})).meta.releaseTag, 'fixture', 'and the saved list stays for a run that reads it');
});

test('CVE list Maven lane: offline or after a failed refresh, an old list is still read and dated', async () => {
	// The Maven lane reads the default cache directory: the isolated root.
	await localList(root, [log4j]);
	const scanner = require('../lib/codecs/maven.codec').nativeScanners.find(s => s.kind === 'cve');
	shift = 300 * DAY;
	const offline = await scanner.scan(mavenDeps, {offline: true});
	assert.ok(offline.matches.some(m => m.cve.id === 'CVE-2021-44228'), 'without a bound, the saved list is read offline');
	savedNow(offline.meta.fetchedAt);
	policy.setRefreshPolicy(BOUND);
	for (const options of [{offline: true}, {queryTtlMs: 365 * DAY}]) {
		const bounded = await scanner.scan(mavenDeps, options);
		assert.ok(bounded.matches.some(m => m.cve.id === 'CVE-2021-44228'), 'the saved list still answers');
		savedNow(bounded.meta.fetchedAt);
	}
});

test('CVE list: native and projected records older than --max-advisory-age are still matched', async () => {
	const store = openAdvisoryStore({cacheDir: dir()});
	try {
		const at = Date.now();
		store.commit({records: [native.cveEnvelope(log4j, {fetchedAt: at}), native.cveEnvelope(goRecord, {fetchedAt: at}), native.cveEnvelope(npmRecord, {fetchedAt: at}),
			native.projectedCveEnvelope(download.extractMavenRelevantCve(log4j), at)]});
		shift = 300 * DAY;
		const npm = new Map([[npmDep.coordKey, npmDep]]);
		const counts = () => [native.matchCveStore(mavenDeps, store).matches.length, matchNativePackages(goDeps, store, {sources: ['cveproject']}).matches.length,
			native.matchNativeNpmCves(npm, store).matches.length];
		assert.deepEqual(counts(), [1, 1, 1]);
		policy.setRefreshPolicy(BOUND);
		assert.deepEqual(counts(), [1, 1, 1], 'the bound does not set saved records aside');
	} finally { store.close(); }
});

test('CVE list: the native source preparation reads saved records older than --max-advisory-age, dated, and asks again online', async () => {
	const {prepareNativeSources} = require('../lib/advisories/native-source-prepare');
	const cacheDir = dir(), store = openAdvisoryStore({cacheDir});
	try {
		store.commit({records: [native.cveEnvelope(goRecord, {fetchedAt: Date.now()})], coverages: [{source: 'cveproject', ecosystem: '*', fetchedAt: Date.now(), complete: true}]});
		shift = 300 * DAY;
		const before = (await prepareNativeSources(goDeps, {cacheDir, store, offline: true, nativeSources: ['cveproject']})).coverage[0];
		assert.equal(before.issue, null, 'offline without a bound, the saved records are read');
		policy.setRefreshPolicy(BOUND);
		const offline = (await prepareNativeSources(goDeps, {cacheDir, store, offline: true, nativeSources: ['cveproject']})).coverage[0];
		assert.equal(offline.issue, null, 'offline, the saved records are read whatever their age');
		assert.equal(offline.status, before.status, 'as without the bound');
		savedNow(offline.fetchedAt);
		assert.equal(offline.savedData, undefined);
		let asked = 0;
		const failing = {cveproject: async () => { asked++; throw Error('HTTP 503'); }};
		const online = await prepareNativeSources(goDeps, {cacheDir, store, nativeSources: ['cveproject'], advisoryQueryTtlMs: 365 * DAY, nativeSourceAdapters: failing});
		assert.equal(asked, 1, 'a TTL longer than the max-age does not keep the saved records online');
		assert.equal(online.coverage[0].issue, 'refresh-failed');
		assert.notEqual(online.coverage[0].status, 'missing', 'the failed refresh falls back to the saved records');
		savedNow(online.coverage[0].fetchedAt);
		assert.match(online.coverage[0].reason, /HTTP 503/);
		assert.doesNotMatch(online.coverage[0].reason, /max-advisory-age/);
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
		assert.equal(matchNativePackages(goDeps, store, {sources: ['cveproject']}).matches.length, 1, 'the saved records stay usable after the failed refresh');
	} finally { store.close(); }
});

test('CVE list: the record metric of a finding is read from a saved record whatever its age', async () => {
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
	assert.equal(after.cve.score, 7.8, 'the bound does not set the record aside');
	assert.equal(after.cve.severity, 'HIGH');
});

// ---- CVE list: the record lane of catalogued products ------------------------------------------------------------

const productFixtures = path.join(__dirname, 'fixtures', 'product-records');
const productRecords = () => fs.readdirSync(productFixtures).map(name => JSON.parse(fs.readFileSync(path.join(productFixtures, name), 'utf8')));

test('CVE record lane: a local list older than --max-advisory-age is read offline with its date, and refreshed online', async () => {
	const cacheDir = dir(), node = catalog.get('node');
	await localList(cacheDir, productRecords());
	shift = 2 * DAY;
	assert.equal(records.localListState(cacheDir, node, {offline: true}).state, 'complete');
	assert.equal(records.localListState(cacheDir, node, {advisoryQueryTtlMs: 30 * DAY}).state, 'complete', 'online, within its TTL');
	policy.setRefreshPolicy(BOUND);
	const offline = records.localListState(cacheDir, node, {offline: true});
	assert.equal(offline.state, 'complete', 'offline, the list is read whatever its age');
	savedNow(offline.fetchedAt);
	assert.equal(offline.savedData, undefined);
	const online = records.localListState(cacheDir, node, {advisoryQueryTtlMs: 30 * DAY});
	assert.equal(online.state, 'stale', 'online, a TTL longer than the max-age does not keep it: the scan refreshes it, and reads it if that fails');
	savedNow(online.fetchedAt);
	const missing = records.localListState(dir(), node, {offline: true});
	assert.equal(missing.state, 'missing');
	assert.equal(missing.savedData?.state, 'missing');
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
	const offline = records.localListState(cacheDir, node, {offline: true});
	assert.equal(offline.state, 'complete', 'offline, the saved rows are read whatever their age');
	savedNow(offline.fetchedAt);
	await importProductRecordsFromRelay([node], {cacheDir, getResource, ttlMs: 30 * DAY});
	assert.ok(asked > first, 'rows within their TTL but older than the max-age are asked again');
});

// ---- NVD product consultations ------------------------------------------------------------------------------------

test('NVD product consultation: a saved answer older than --max-advisory-age is still used and dated, offline or after a failed refresh', async () => {
	const {consultProduct} = require('../lib/artifacts/product-advisories');
	const cacheDir = dir(), request = {ns: 'max-age-products', cpe: 'cpe:2.3:a:example:demo:*:*:*:*:*:*:*:*', version: '1.0.0', scheme: null};
	const answer = async () => ({body: {vulnerabilities: []}, observed: () => ({fetchedAt: Date.now(), stale: false})});
	await consultProduct({...request, read: answer}, {cacheDir});
	shift = 300 * DAY;
	assert.ok((await consultProduct({...request, read: answer}, {cacheDir, offline: true})).saved, 'without a bound, the saved answer is read offline');
	policy.setRefreshPolicy(BOUND);
	const offline = await consultProduct({...request, read: answer}, {cacheDir, offline: true});
	savedNow(offline.saved.fetchedAt);
	assert.equal(offline.error, undefined);
	let asked = 0;
	const failed = await consultProduct({...request, read: async () => { asked++; throw Error('HTTP 503'); }}, {cacheDir});
	assert.equal(asked, 1, 'online, the old answer is asked again');
	savedNow(failed.saved.fetchedAt);
	assert.equal(failed.error, 'HTTP 503', 'the failed refresh is stated and the saved answer kept');
	await assert.rejects(consultProduct({...request, read: answer}, {cacheDir: dir(), offline: true}), error => error.kind === 'limit' && error.savedData?.state === 'missing');
});

// ---- endoflife.date -----------------------------------------------------------------------------------------------

test('endoflife.date: a saved lifecycle older than --max-advisory-age is still used, offline or after a failed refresh', async () => {
	const {fetchEndoflife} = require('../lib/maintenance/outdated');
	const NOW = realNow(), cycles = [{cycle: '5.4', eol: '2020-01-01'}];
	const cache = () => ({meta: {fetchedAt: NOW - 30 * DAY}, entries: {symfony: cycles}, fetchedAt: {symfony: NOW - 30 * DAY}});
	assert.deepEqual(await fetchEndoflife('symfony', cache(), {now: NOW, offline: true}), cycles, 'without a bound, the saved lifecycle is read offline');
	policy.setRefreshPolicy({maxAgeMs: DAY});
	const refused = [];
	const onTooOld = (product, reason) => refused.push([product, reason]);
	assert.deepEqual(await fetchEndoflife('symfony', cache(), {now: NOW, offline: true, onTooOld}), cycles);
	const failing = cache();
	let asked = 0;
	assert.deepEqual(await fetchEndoflife('symfony', failing, {now: NOW, onTooOld, fetcher: async () => { asked++; throw Error('ENETUNREACH'); }}), cycles, 'a failed refresh falls back to the saved lifecycle');
	assert.equal(asked, 1);
	assert.deepEqual(failing.entries.symfony, cycles, 'the saved lifecycle is kept');
	assert.equal(failing.fetchedAt.symfony, NOW - 30 * DAY, 'with its own date: the failed refresh does not make it look current');
	assert.deepEqual(refused, [], 'nothing is refused for its age');
});

// ---- GCVE ---------------------------------------------------------------------------------------------------------

const gcveRaw = {cveMetadata: {vulnId: 'GCVE-1-max-age', state: 'PUBLISHED', dateUpdated: '2026-01-01T00:00:00Z'}, containers: {cna: {affected: [{packageURL: 'pkg:npm/gcve-test', versions: [{version: '1.0.0', status: 'affected'}]}], x_gcve: [{vulnId: 'GCVE-1-max-age', recordType: 'advisory'}]}}};
const gcveDep = makeDepRecord({ecosystem: 'npm', name: 'gcve-test', version: '1.0.0'});

test('GCVE: native records older than --max-advisory-age are still matched', async () => {
	const {buildGcveIndex} = require('../lib/providers/gcve/local-index');
	const store = openAdvisoryStore({cacheDir: dir()});
	try {
		const index = buildGcveIndex([{gna: 1, sourceUrl: 'https://example.org/feed', collectedAt: new Date().toISOString(), complete: true, records: [gcveRaw]}]);
		await native.importGcveIndex(store, index);
		shift = 300 * DAY;
		const deps = new Map([[gcveDep.coordKey, gcveDep]]);
		const counts = () => [native.matchGcveStore(deps, store).matches.length, matchNativePackages(deps, store, {sources: ['gcve']}).matches.length];
		assert.deepEqual(counts(), [1, 1]);
		policy.setRefreshPolicy(BOUND);
		assert.deepEqual(counts(), [1, 1], 'the bound does not set saved records aside');
	} finally { store.close(); }
});

test('GCVE: a saved index older than --max-advisory-age is dated and still read offline', async () => {
	const {buildGcveIndex, writeGcveIndex, gcveIndexDate, gcveTooOld} = require('../lib/providers/gcve/local-index');
	const {updateGcveIndex} = require('../lib/providers/gcve/feed');
	const cacheDir = dir(), file = path.join(cacheDir, 'gcve-data', 'index.json');
	const index = buildGcveIndex([{gna: 1, sourceUrl: 'https://example.org/feed', collectedAt: new Date().toISOString(), complete: true, records: [gcveRaw]}]);
	writeGcveIndex(file, index);
	shift = 300 * DAY;
	savedNow(gcveIndexDate(index));
	assert.equal(gcveTooOld(gcveIndexDate(index)), null, 'without a bound, any date');
	assert.ok((await updateGcveIndex({cacheFile: file, offline: true})).index, 'without a bound, the saved index is read offline');
	policy.setRefreshPolicy(BOUND);
	assert.equal(gcveTooOld(gcveIndexDate(index)), null, 'nothing is too old any more');
	const offline = await updateGcveIndex({cacheFile: file, offline: true});
	assert.ok(offline.index, 'the saved index is read whatever its age');
	savedNow(gcveIndexDate(offline.index));
});
