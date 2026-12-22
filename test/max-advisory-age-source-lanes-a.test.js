'use strict';
// --max-advisory-age (now an alias of --max-age) no longer sets saved data aside. The Alpine tracker,
// the Android security bulletins, the Ruby advisory database, CERT-FR and the RetireJS signatures read
// their saved data whatever its age — offline, as the fallback of a failed refresh — and state its date
// (coverage fetchedAt, onConsulted), so that the verification judges whether the check counts
// (lib/freshness/verification.js). Online, data older than the bound is asked again. Offline, a lane
// with nothing saved still says so (kind 'limit', savedData state 'missing').
const root = require('./helpers/isolated-cache')('max-age-lanes-a');
const {test, afterEach} = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const policy = require('../lib/cache/policy');
const providers = require('../lib/providers');
const {createCacheRepository} = require('../lib/cache/repository');
const {warningKind} = require('../lib/scan/reliability');

// No lookup leaves the machine: a lane that uses the global fetch fails at once.
globalThis.fetch = async () => { throw Error('network'); };
const noNetwork = async () => { throw Error('network used'); };
const HOUR = 3600000, DAY = 24 * HOUR;
// The offline note the parent folds into one freshness warning (lib/cache/policy.js savedDataNote).
function offlineNote(item, source, state) {
	assert.equal(item.kind, 'limit');
	assert.equal(item.savedData?.source, source);
	assert.equal(item.savedData.state, state);
}
let serial = 0;
const dir = name => fs.mkdtempSync(path.join(root, `${name}-${++serial}-`));
// Backdate saved entries: value.fetchedAt (when the value carries one) and the row date.
function backdate(cacheDir, namespace, match, at) {
	const repo = createCacheRepository(cacheDir);
	for (const [key, entry] of [...repo.entries(namespace)]) {
		if (!match(key)) continue;
		const value = entry.value && typeof entry.value === 'object' && !Buffer.isBuffer(entry.value) && 'fetchedAt' in entry.value ? {...entry.value, fetchedAt: at} : entry.value;
		repo.put(namespace, key, value, {fetchedAt: at, stale: entry.stale});
	}
}
afterEach(() => {
	policy.setRefreshPolicy({});
	providers.configureResourceRoute({proxyUrl: null, hosted: false, store: null, hostedStore: null, health: null, fetcher: null});
});

// ── Alpine tracker ─────────────────────────────────────────────────────────────────
const {assessAlpineTracker} = require('../lib/providers/alpine/tracker');
const ALPINE = 'https://security.alpinelinux.org', ALPINE_CVE = 'CVE-2026-27171';
const apk = [{manager: 'apk', name: 'zlib', sourceName: 'zlib', sourceVersion: '1.3.1-r0'}], alpine = {id: 'alpine', versionId: '3.19.1'};
const alpineFetcher = calls => async url => {
	calls.push(url);
	if (url.includes('/srcpkg/')) return Response.json({id: url, cpeMatch: [{package: url, vuln: `${ALPINE}/vuln/${ALPINE_CVE}`}]});
	return Response.json({id: url, state: [{packageVersion: `${ALPINE}/srcpkg/zlib/1.3.1-r0`, repo: '3.19-main', fixed: false}]});
};

test('Alpine tracker: entries older than --max-advisory-age are still read offline, dated, and asked again online', async () => {
	const cacheDir = dir('alpine'), calls = [], at = Date.now() - 2 * HOUR;
	await assessAlpineTracker(apk, alpine, {cacheDir, fetcher: alpineFetcher(calls)});
	assert.equal(calls.length, 2);
	backdate(cacheDir, 'catalogue', key => key.startsWith('alpine-tracker-'), at);
	const saved = await assessAlpineTracker(apk, alpine, {cacheDir, offline: true, fetcher: noNetwork});
	assert.equal(saved.observations.length, 1, 'without the option, saved entries are read offline');
	assert.equal(saved.coverage.execution, 'completed');
	assert.equal(saved.coverage.fetchedAt, at, 'the check states the date of the saved data');
	const reused = await assessAlpineTracker(apk, alpine, {cacheDir, fetcher: noNetwork});
	assert.equal(reused.observations.length, 1, 'without the option, an entry within its 24h lifetime is reused online');

	// The bound no longer sets the saved entries aside: they are read and dated, and the verification
	// judges whether a check of that date counts (lib/freshness/verification.js).
	policy.setRefreshPolicy({maxAgeMs: HOUR});
	const bounded = await assessAlpineTracker(apk, alpine, {cacheDir, offline: true, fetcher: noNetwork});
	assert.equal(bounded.observations.length, 1, 'the saved entry is used whatever its age');
	assert.equal(bounded.observations[0].observedAt, new Date(at).toISOString(), 'the observation carries the date of the saved entry');
	assert.equal(bounded.coverage.execution, 'completed');
	assert.equal(bounded.coverage.fetchedAt, at, 'the check carries the date of the saved data');
	assert.equal(bounded.coverage.savedData, undefined, 'no saved-data note: the data is there');
	assert.deepEqual(bounded.diagnostics, []);
	const empty = await assessAlpineTracker(apk, alpine, {cacheDir: dir('alpine-empty'), offline: true, fetcher: noNetwork});
	offlineNote(empty.coverage, 'alpine-tracker', 'missing');

	// Online: the entry within its 24h lifetime but older than the bound is asked again.
	const asked = [];
	const fresh = await assessAlpineTracker(apk, alpine, {cacheDir, fetcher: alpineFetcher(asked)});
	assert.equal(asked.length, 2);
	assert.equal(fresh.observations.length, 1);
	assert.equal(fresh.coverage.execution, 'completed');
	assert.ok(fresh.coverage.fetchedAt > at, 'the new answer carries its own date');
});

test('Alpine tracker offline: a stale saved observation that is used does not leave the check open', async () => {
	const cacheDir = dir('alpine-stale'), calls = [];
	await assessAlpineTracker(apk, alpine, {cacheDir, fetcher: alpineFetcher(calls)});
	const repo = createCacheRepository(cacheDir);
	for (const [key, entry] of [...repo.entries('catalogue')]) if (key.startsWith('alpine-tracker-')) repo.put('catalogue', key, {...entry.value, stale: true}, {fetchedAt: entry.fetchedAt});
	const offline = await assessAlpineTracker(apk, alpine, {cacheDir, offline: true, fetcher: noNetwork});
	assert.equal(offline.coverage.execution, 'completed');
	assert.equal(offline.observations[0].stale, true, 'the observation keeps its mark');
});

test('Alpine tracker: a remembered 404 older than --max-advisory-age is still replayed offline, and asked again online', async () => {
	const cacheDir = dir('alpine-404'), p = [{manager: 'apk', name: 'nginx-module-njs', sourceName: 'nginx-module-njs', sourceVersion: '1.27.4.0.8.9-r1'}], d = {id: 'alpine', versionId: '3.21.3'};
	const at = Date.now() - 2 * HOUR;
	await assessAlpineTracker(p, d, {cacheDir, fetcher: async () => new Response('', {status: 404})});
	backdate(cacheDir, 'catalogue', key => key.startsWith('alpine-tracker-'), at);
	const saved = await assessAlpineTracker(p, d, {cacheDir, offline: true, fetcher: noNetwork});
	assert.equal(saved.coverage.execution, 'completed');
	assert.equal(saved.diagnostics[0].code, 'record-not-listed');
	policy.setRefreshPolicy({maxAgeMs: HOUR});
	const bounded = await assessAlpineTracker(p, d, {cacheDir, offline: true, fetcher: noNetwork});
	assert.equal(bounded.coverage.execution, 'completed', 'the remembered absence is the tracker\'s answer, whatever its age');
	assert.equal(bounded.diagnostics[0].code, 'record-not-listed');
	assert.equal(bounded.coverage.savedData, undefined);
	let calls = 0;
	await assessAlpineTracker(p, d, {cacheDir, fetcher: async () => { calls++; return new Response('', {status: 404}); }});
	assert.equal(calls, 1, 'online, the remembered absence older than the bound is asked again');
});

// ── Android security bulletins ─────────────────────────────────────────────────────
const {assessAndroidUpdates} = require('../lib/providers/android');
const {NAMESPACE: ANDROID} = require('../lib/providers/android/data');
const androidFeed = () => JSON.parse(fs.readFileSync(path.join(__dirname, 'fixtures/android/sdk34-june2025.json'), 'utf8'));
const identity = (spl = '2025-05-05') => ({id: 'android', versionId: '14', android: {schema: 'android-identity/1', sdk: 34, codename: 'REL', securityPatch: spl, vendorSecurityPatch: null, origin: 'filesystem-properties',
	evidence: Object.entries({release: '14', sdk: '34', codename: 'REL', security_patch: spl}).map(([key, value]) => ({key: 'ro.build.version.' + key, value, partition: 'system', path: 'system/build.prop'})), conflicts: [], issues: []}});
const feedCheck = r => r.coverage.find(c => c.collector === 'android-security-updates');

test('Android bulletins: a saved feed older than --max-advisory-age is still used and dated, offline or after a failed refresh', async () => {
	const cacheDir = dir('android'), at = Date.now() - 2 * HOUR;
	await assessAndroidUpdates(identity(), {cacheDir, fetcher: async () => Response.json(androidFeed())});
	backdate(cacheDir, ANDROID, key => key === 'sdk:34', at);
	const saved = await assessAndroidUpdates(identity(), {cacheDir, offline: true, fetcher: noNetwork});
	assert.equal(saved.status, 'missing-updates', 'without the option, the saved feed is read offline');
	assert.equal(feedCheck(saved).execution, 'completed', 'offline, a saved feed past its lifetime is not reported stale');
	assert.equal(feedCheck(saved).fetchedAt, at);
	assert.ok(!saved.warnings.some(w => w.reason === 'android-security-updates'));
	const reused = await assessAndroidUpdates(identity(), {cacheDir, fetcher: noNetwork});
	assert.equal(reused.status, 'missing-updates', 'without the option, a feed within its lifetime is reused online');

	policy.setRefreshPolicy({maxAgeMs: HOUR});
	const offline = await assessAndroidUpdates(identity(), {cacheDir, offline: true, fetcher: noNetwork});
	assert.equal(offline.status, 'missing-updates', 'offline, the saved feed is used whatever its age');
	assert.equal(offline.missingUpdates.length, saved.missingUpdates.length);
	assert.equal(feedCheck(offline).execution, 'completed');
	assert.equal(feedCheck(offline).fetchedAt, at, 'the check carries the date of the saved feed');
	assert.equal(feedCheck(offline).savedData, undefined, 'no saved-data note: the feed is there');
	assert.ok(!offline.warnings.some(w => w.reason === 'android-security-updates'));
	assert.ok(!offline.warnings.some(w => /older than --max-advisory-age/.test(w.message || '')));
	// Online, a failed refresh falls back to the saved feed: its updates are reported, dated.
	const failed = await assessAndroidUpdates(identity(), {cacheDir, fetcher: async () => new Response('', {status: 503})});
	assert.equal(failed.missingUpdates.length, saved.missingUpdates.length, 'the saved feed still answers');
	assert.equal(feedCheck(failed).fetchedAt, at);
	assert.match(feedCheck(failed).reason, /HTTP 503/);
	assert.doesNotMatch(feedCheck(failed).reason, /max-advisory-age/);
	const empty = await assessAndroidUpdates(identity(), {cacheDir: dir('android-empty'), offline: true});
	offlineNote(feedCheck(empty), 'android-security-updates', 'missing');
	let calls = 0;
	const asked = await assessAndroidUpdates(identity(), {cacheDir, fetcher: async () => { calls++; return Response.json(androidFeed()); }});
	assert.equal(calls, 1, 'online, a feed within its 4h lifetime but older than the bound is asked again');
	assert.equal(asked.status, 'missing-updates');
	assert.ok(feedCheck(asked).fetchedAt > at);
});

// ── Ruby advisory database ─────────────────────────────────────────────────────────
const ruby = require('../lib/providers/rubysec/advisories');
const rack = {gem: 'rack', id: 'CVE-2099-0001', aliases: [], file: 'gems/rack/CVE-2099-0001.yml', title: 'Fixture', description: 'Fixture', url: null,
	date: '2099-01-01', score: 7.5, patched: ['>= 2.0.0'], unaffected: [], related: []};
const gems = new Map([['ruby:rack', {ecosystem: 'ruby', name: 'rack', version: '1.0.0', coordKey: 'ruby:rack'}]]);
const saveRuby = (cacheDir, at) => createCacheRepository(cacheDir).put('rubysec', 'advisory-db', {format: 1, fetchedAt: at, count: 1, gems: {rack: [rack]}}, {fetchedAt: at});

test('RubySec: a saved database older than --max-advisory-age is still used and dated, offline or after a failed refresh', async () => {
	const cacheDir = dir('rubysec');
	const at = Date.now() - 2 * HOUR, consulted = [];
	saveRuby(cacheDir, at);
	const dated = () => consulted.splice(0).map(([dep, source, version, fetchedAt]) => [dep.name, source, version, fetchedAt]);
	assert.equal((await ruby.queryRubyAdvisories(gems, {cacheDir, offline: true, fetcher: noNetwork, onConsulted: (...args) => consulted.push(args)})).length, 1);
	assert.deepEqual(dated(), [['rack', 'rubysec', '1.0.0', at]], 'consulted with the date of the data');
	assert.equal((await ruby.queryRubyAdvisories(gems, {cacheDir, fetcher: noNetwork})).length, 1, 'within its 4h lifetime, reused online');

	policy.setRefreshPolicy({maxAgeMs: HOUR});
	assert.equal((await ruby.queryRubyAdvisories(gems, {cacheDir, offline: true, fetcher: noNetwork, onConsulted: (...args) => consulted.push(args)})).length, 1,
		'offline, the saved database answers whatever its age');
	assert.deepEqual(dated(), [['rack', 'rubysec', '1.0.0', at]], 'the check carries the date of the saved database, for the verification to judge');
	let calls = 0;
	const warnings = [];
	const fallback = await ruby.queryRubyAdvisories(gems, {cacheDir, onWarning: w => warnings.push(w), onConsulted: (...args) => consulted.push(args),
		fetcher: async () => { calls++; return new Response('', {status: 503}); }});
	assert.equal(calls, 1, 'online, a database within its lifetime but older than the bound is asked again');
	assert.equal(fallback.length, 1, 'the failed refresh falls back to the saved database');
	assert.deepEqual(dated(), [['rack', 'rubysec', '1.0.0', at]]);
	assert.equal(warnings.length, 1);
	assert.equal(warnings[0].type, 'source-stale');
	assert.match(warnings[0].message, /HTTP 503.*the copy of \d{4}-\d{2}-\d{2} was used/);
	await assert.rejects(ruby.queryRubyAdvisories(gems, {cacheDir: dir('rubysec-empty'), offline: true}), error => { offlineNote(error, 'rubysec', 'missing'); return true; });
});

// ── CERT-FR ────────────────────────────────────────────────────────────────────────
const certfr = require('../lib/providers/certfr/enrich');
const {enrichEuropeanFindings, europeanAdapters} = require('../lib/findings/enrichment');
const CERTFR_CVE = 'CVE-2025-11111';
const saveCertFr = (cacheDir, at) => createCacheRepository(cacheDir).put('catalogue', 'certfr', {meta: {fetchedAt: at, recheckedAt: at},
	entries: {'CERTFR-2025-AVI-0001': {kind: 'avis', rev: '2025-01-01T00:00:00', title: 'Fixture', cves: [CERTFR_CVE]}}}, {fetchedAt: at});
const certfrLane = (cacheDir, options) => {
	const matches = [{cve: {id: CERTFR_CVE}}];
	return enrichEuropeanFindings(matches, {cacheDir, hostedProxy: false, europeanAdapters: europeanAdapters.filter(a => a.id === 'certfr'), ...options}).then(r => ({...r, matches}));
};

test('CERT-FR: an index older than --max-advisory-age is still used and dated, offline or after a failed refresh', async () => {
	const cacheDir = dir('certfr'), at = Date.now() - 2 * HOUR;
	saveCertFr(cacheDir, at);
	const saved = await certfrLane(cacheDir, {offline: true, fetcher: noNetwork});
	assert.equal(saved.matches[0].cve.certfr?.length, 1, 'without the option, the saved index is read offline');
	assert.equal(saved.coverage[0].execution, 'completed');
	assert.equal(saved.coverage[0].fetchedAt, at);
	let calls = 0;
	const counting = async () => { calls++; throw Error('network'); };
	const reused = await certfrLane(cacheDir, {offline: false, fetcher: counting});
	assert.equal(reused.matches[0].cve.certfr?.length, 1);
	assert.equal(calls, 0, 'within its 4h lifetime, the index is reused online');

	policy.setRefreshPolicy({maxAgeMs: HOUR});
	const direct = [{cve: {id: CERTFR_CVE}}];
	await certfr.enrichCertFr(direct, {cacheDir, offline: true});
	assert.equal(direct[0].cve.certfr?.length, 1, 'enrichCertFr offline applies the saved index whatever its age');
	for (const options of [{offline: true, fetcher: noNetwork}, {offline: false, fetcher: counting}]) {
		const used = await certfrLane(cacheDir, options);
		assert.equal(used.matches[0].cve.certfr?.length, 1, 'the saved index answers');
		assert.equal(used.coverage[0].execution, 'completed');
		assert.equal(used.coverage[0].result, 'enriched');
		assert.equal(used.coverage[0].fetchedAt, at, 'the check carries the date of the saved index');
		assert.equal(used.coverage[0].savedData, undefined);
		assert.deepEqual(used.warnings, []);
		assert.equal(used.matches[0].cve.cveEvidence[0].certfrEvidence.status, 'enriched');
		const empty = await certfrLane(dir('certfr-empty'), options);
		assert.equal(empty.coverage[0].result, 'unavailable');
		if (options.offline) offlineNote(empty.warnings[0], 'certfr', 'missing');
		else assert.equal(empty.warnings[0].savedData, undefined);
	}
	assert.ok(calls >= 1, 'online, an index within its lifetime but older than the bound is refreshed');
});

test('CERT-FR: saved hosted references older than --max-advisory-age are still replayed offline, dated', async () => {
	const cacheDir = dir('certfr-targeted'), at = Date.now() - 2 * HOUR;
	createCacheRepository(cacheDir).put('catalogue', 'certfr-targeted', {entries: {[CERTFR_CVE]: {items: [{ref: 'CERTFR-2025-AVI-0001', kind: 'avis', title: 'Fixture'}], fetchedAt: at, stale: false}}}, {fetchedAt: at});
	const saved = await certfrLane(cacheDir, {offline: true, fetcher: noNetwork});
	assert.equal(saved.matches[0].cve.certfr?.length, 1);
	policy.setRefreshPolicy({maxAgeMs: HOUR});
	const used = await certfrLane(cacheDir, {offline: true, fetcher: noNetwork});
	assert.equal(used.matches[0].cve.certfr?.length, 1);
	assert.equal(used.coverage[0].result, 'enriched');
	assert.equal(used.coverage[0].fetchedAt, at);
	assert.doesNotMatch(used.coverage[0].reason || '', /max-advisory-age/);
});

// ── RetireJS ───────────────────────────────────────────────────────────────────────
const retire = require('../lib/providers/retire/scan');
const {collectImageJs, assessImageJs, POLICY} = require('../lib/artifacts/retire');
const SIGNATURES = JSON.stringify({jquery: {extractors: {filename: ['jquery-(§§version§§)\\.js']}, vulnerabilities: [{below: '2.0.0', severity: 'high', identifiers: {CVE: ['CVE-2025-12345'], summary: 'Fixture'}, info: ['https://example.test/advisory']}]}});
const saveSignatures = (cacheDir, at) => createCacheRepository(cacheDir).put('auxiliary', 'retire-signatures', SIGNATURES, {fetchedAt: at});
function imageRoot() {
	const rootfs = dir('retire-root'), file = path.join(rootfs, 'app/jquery-1.0.0.js');
	fs.mkdirSync(path.dirname(file), {recursive: true});
	fs.writeFileSync(file, 'fixture');
	return rootfs;
}
const retireTarget = deps => ({id: 't1', coverage: [{collector: 'image-retire', capability: 'inventory', execution: 'completed', policy: POLICY}], deps});

test('RetireJS images: signatures older than --max-advisory-age are still used and dated, offline or after a failed refresh', async () => {
	const cacheDir = dir('retire'), rootfs = imageRoot(), at = Date.now() - 2 * HOUR;
	saveSignatures(cacheDir, at);
	const saved = await collectImageJs(rootfs, {cacheDir, offline: true});
	assert.equal(saved.deps.length, 1, 'without the option, saved signatures identify the library offline');
	assert.equal(saved.coverage.execution, 'completed');
	const assessed = await assessImageJs(retireTarget(saved.deps), {cacheDir, offline: true, imageRetire: true});
	assert.equal(assessed.matches.length, 1);
	let calls = 0;
	const counting = async () => { calls++; throw Error('network'); };
	assert.deepEqual(await retire.warmRetireSignatures({cacheDir, fetcher: counting}), {ok: true, cached: true});
	assert.equal(calls, 0, 'within their lifetime, the signatures are reused online');

	policy.setRefreshPolicy({maxAgeMs: HOUR});
	assert.deepEqual(await retire.warmRetireSignatures({cacheDir, offline: true}), {ok: true, cached: true}, 'offline, the saved signatures are there whatever their age');
	assert.equal(await retire.ensureSignatures({cacheDir, offline: true}), true);
	for (const options of [{offline: true}, {fetcher: counting}]) {
		const inventory = await collectImageJs(rootfs, {cacheDir, ...options});
		assert.equal(inventory.deps.length, 1, 'the saved signatures identify the library');
		assert.equal(inventory.coverage.execution, options.offline ? 'completed' : 'partial', 'online, the failed refresh leaves the inventory partial, as without the bound');
		assert.equal(inventory.coverage.fetchedAt, at, 'the check carries the date of the signatures');
		assert.equal(inventory.coverage.signaturesAt, new Date(at).toISOString());
		assert.equal(inventory.coverage.savedData, undefined);
		const advisories = await assessImageJs(retireTarget(inventory.deps), {cacheDir, imageRetire: true, ...options});
		assert.equal(advisories.matches.length, 1, 'and still find its vulnerability');
		assert.equal(advisories.coverage.fetchedAt, at);
		assert.ok(![...inventory.warnings, ...advisories.warnings].some(w => /max-advisory-age/.test(w.message)));
		if (options.offline) assert.deepEqual(inventory.warnings, [], 'offline, the replay of the saved signatures is no warning');
		else assert.match(inventory.warnings[0].message, /network/, 'online, the failed refresh is stated');
	}
	assert.ok(calls >= 1, 'online, signatures within their lifetime but older than the bound are asked again');
	assert.equal(await retire.ensureSignatures({cacheDir, fetcher: counting}), true, 'a failed refresh falls back to the saved signatures');
	const empty = await collectImageJs(rootfs, {cacheDir: dir('retire-empty'), offline: true});
	assert.equal(empty.coverage.execution, 'not-run');
	offlineNote(empty.coverage, 'retire', 'missing');
});

test('RetireJS sources: old signatures and the results computed with them are still used offline', async () => {
	const cacheDir = path.dirname(retire.RETIRE_SIG_DIR), src = dir('retire-src');
	saveSignatures(cacheDir, Date.now() - 2 * DAY);
	assert.equal(await retire.ensureSignatures({offline: true}), true);
	const body = {data: []};
	retire.writeCache(src, body, Date.now() - 2 * DAY);
	assert.deepEqual(retire.readCache(src), body, 'without the option, a recent result is reused');
	policy.setRefreshPolicy({maxAgeMs: DAY});
	assert.equal(await retire.ensureSignatures({offline: true}), true, 'the bound does not set the saved signatures aside');
	assert.deepEqual(retire.readCache(src), body, 'nor the result computed with them');
	const diag = {};
	assert.deepEqual(await retire.runRetire(src, {offline: true, diag}), body);
	assert.equal(diag.error, undefined);
	assert.equal(diag.savedData, undefined);
	const scanned = await retire.scanWithRetireFull(src, {offline: true});
	assert.equal(scanned.error, null);
	assert.equal(scanned.warning, undefined);
	// Nothing saved at all: offline, a limit of the replay (state 'missing'), not a scan failure.
	createCacheRepository(cacheDir).delete('auxiliary', 'retire-signatures');
	const missing = await retire.scanWithRetireFull(dir('retire-src-empty'), {offline: true});
	assert.equal(missing.error, null);
	offlineNote(missing.warning, 'retire', 'missing');
	assert.equal(warningKind(missing.warning), 'limit');
});
