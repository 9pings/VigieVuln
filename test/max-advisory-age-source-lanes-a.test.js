'use strict';
// --max-advisory-age bounds the saved data of the Alpine tracker, the Android security bulletins,
// the Ruby advisory database, CERT-FR and the RetireJS signatures: offline, as the fallback of a
// failed refresh, or as data still within its own lifetime online. Older data is no answer: the
// lane reports what it reports when nothing is saved, and says why. Offline, that is a limit of
// the replay (kind 'limit', savedData) and saved data that is used is not reported stale; online,
// a source that should have answered and left no usable data is a failure.
const root = require('./helpers/isolated-cache')('max-age-lanes-a');
const {test, afterEach} = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const policy = require('../lib/cache/policy');
const providers = require('../lib/providers');
const {createCacheRepository} = require('../lib/cache/repository');
const {checkKind, warningKind} = require('../lib/scan/reliability');

// No lookup leaves the machine: a lane that uses the global fetch fails at once.
globalThis.fetch = async () => { throw Error('network'); };
const noNetwork = async () => { throw Error('network used'); };
const HOUR = 3600000, DAY = 24 * HOUR;
const TOO_OLD = /\(\d{4}-\d{2}-\d{2}\): older than --max-advisory-age, not used/;
// The offline note the parent folds into one freshness warning (lib/cache/policy.js savedDataNote).
function offlineNote(item, source, state) {
	assert.equal(item.kind, 'limit');
	assert.equal(item.savedData?.source, source);
	assert.equal(item.savedData.state, state);
	if (state === 'too-old') assert.ok(item.savedData.fetchedAt > 0 && item.savedData.fetchedAt < Date.now() - HOUR);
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

test('Alpine tracker: entries older than --max-advisory-age are no answer offline and are asked again online', async () => {
	const cacheDir = dir('alpine'), calls = [];
	await assessAlpineTracker(apk, alpine, {cacheDir, fetcher: alpineFetcher(calls)});
	assert.equal(calls.length, 2);
	backdate(cacheDir, 'catalogue', key => key.startsWith('alpine-tracker-'), Date.now() - 2 * HOUR);
	const saved = await assessAlpineTracker(apk, alpine, {cacheDir, offline: true, fetcher: noNetwork});
	assert.equal(saved.observations.length, 1, 'without the option, saved entries are read offline');
	assert.equal(saved.coverage.execution, 'completed');
	assert.ok(saved.coverage.fetchedAt < Date.now() - HOUR, 'the check states the date of the saved data');
	const reused = await assessAlpineTracker(apk, alpine, {cacheDir, fetcher: noNetwork});
	assert.equal(reused.observations.length, 1, 'without the option, an entry within its 24h lifetime is reused online');

	policy.setRefreshPolicy({maxAgeMs: HOUR});
	const refused = await assessAlpineTracker(apk, alpine, {cacheDir, offline: true, fetcher: noNetwork});
	assert.deepEqual(refused.observations, []);
	assert.equal(refused.coverage.execution, 'partial');
	assert.equal(checkKind(refused.coverage), 'limit', 'offline, as with nothing saved: a limit of the replay');
	offlineNote(refused.coverage, 'alpine-tracker', 'too-old');
	offlineNote(refused.diagnostics[0], 'alpine-tracker', 'too-old');
	assert.match(refused.coverage.reason, TOO_OLD);
	assert.match(refused.diagnostics[0].reason, /^Saved Alpine tracker entry/);
	assert.match(refused.diagnostics[0].reason, TOO_OLD);
	const empty = await assessAlpineTracker(apk, alpine, {cacheDir: dir('alpine-empty'), offline: true, fetcher: noNetwork});
	offlineNote(empty.coverage, 'alpine-tracker', 'missing');

	// Online: failing source, too-old entry → no fallback.
	const failed = await assessAlpineTracker(apk, alpine, {cacheDir, fetcher: async () => new Response('', {status: 503})});
	assert.deepEqual(failed.observations, []);
	assert.equal(failed.coverage.execution, 'partial');
	assert.equal(checkKind(failed.coverage), 'failure', 'online, a source that should have answered: a failure');
	assert.equal(failed.coverage.savedData, undefined);
	// Online: the entry within its 24h lifetime but older than the bound is asked again.
	const asked = [];
	const fresh = await assessAlpineTracker(apk, alpine, {cacheDir, fetcher: alpineFetcher(asked)});
	assert.equal(asked.length, 2);
	assert.equal(fresh.observations.length, 1);
	assert.equal(fresh.coverage.execution, 'completed');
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

test('Alpine tracker: a remembered 404 older than --max-advisory-age is not replayed as not listed', async () => {
	const cacheDir = dir('alpine-404'), p = [{manager: 'apk', name: 'nginx-module-njs', sourceName: 'nginx-module-njs', sourceVersion: '1.27.4.0.8.9-r1'}], d = {id: 'alpine', versionId: '3.21.3'};
	await assessAlpineTracker(p, d, {cacheDir, fetcher: async () => new Response('', {status: 404})});
	backdate(cacheDir, 'catalogue', key => key.startsWith('alpine-tracker-'), Date.now() - 2 * HOUR);
	const saved = await assessAlpineTracker(p, d, {cacheDir, offline: true, fetcher: noNetwork});
	assert.equal(saved.coverage.execution, 'completed');
	assert.equal(saved.diagnostics[0].code, 'record-not-listed');
	policy.setRefreshPolicy({maxAgeMs: HOUR});
	const refused = await assessAlpineTracker(p, d, {cacheDir, offline: true, fetcher: noNetwork});
	assert.equal(refused.coverage.execution, 'partial');
	assert.notEqual(refused.diagnostics[0].code, 'record-not-listed');
	assert.match(refused.diagnostics[0].reason, TOO_OLD);
	offlineNote(refused.coverage, 'alpine-tracker', 'too-old');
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

test('Android bulletins: a saved feed older than --max-advisory-age is not used, offline or after a failed refresh', async () => {
	const cacheDir = dir('android');
	await assessAndroidUpdates(identity(), {cacheDir, fetcher: async () => Response.json(androidFeed())});
	backdate(cacheDir, ANDROID, key => key === 'sdk:34', Date.now() - 2 * HOUR);
	const saved = await assessAndroidUpdates(identity(), {cacheDir, offline: true, fetcher: noNetwork});
	assert.equal(saved.status, 'missing-updates', 'without the option, the saved feed is read offline');
	assert.equal(feedCheck(saved).execution, 'completed', 'offline, a saved feed past its lifetime is not reported stale');
	assert.ok(feedCheck(saved).fetchedAt < Date.now() - HOUR);
	assert.ok(!saved.warnings.some(w => w.reason === 'android-security-updates'));
	const reused = await assessAndroidUpdates(identity(), {cacheDir, fetcher: noNetwork});
	assert.equal(reused.status, 'missing-updates', 'without the option, a feed within its lifetime is reused online');

	policy.setRefreshPolicy({maxAgeMs: HOUR});
	for (const options of [{offline: true, fetcher: noNetwork}, {fetcher: async () => new Response('', {status: 503})}]) {
		const refused = await assessAndroidUpdates(identity(), {cacheDir, ...options});
		assert.equal(refused.status, 'unavailable');
		assert.equal(refused.missingUpdates.length, 0);
		const check = feedCheck(refused), warning = refused.warnings.find(w => w.reason === 'android-security-updates');
		assert.equal(check.execution, 'failed');
		assert.match(check.reason, /Saved Android security bulletin feed/);
		assert.match(check.reason, TOO_OLD);
		assert.match(warning.message, TOO_OLD);
		if (options.offline) {
			assert.equal(checkKind(check), 'limit');
			offlineNote(check, 'android-security-updates', 'too-old');
			offlineNote(warning, 'android-security-updates', 'too-old');
		} else {
			assert.equal(checkKind(check), 'failure');
			assert.equal(warning.kind, 'failure');
			assert.equal(check.savedData, undefined);
		}
	}
	const empty = await assessAndroidUpdates(identity(), {cacheDir: dir('android-empty'), offline: true});
	offlineNote(feedCheck(empty), 'android-security-updates', 'missing');
	let calls = 0;
	const asked = await assessAndroidUpdates(identity(), {cacheDir, fetcher: async () => { calls++; return Response.json(androidFeed()); }});
	assert.equal(calls, 1, 'online, a feed within its 4h lifetime but older than the bound is asked again');
	assert.equal(asked.status, 'missing-updates');
});

// ── Ruby advisory database ─────────────────────────────────────────────────────────
const ruby = require('../lib/providers/rubysec/advisories');
const rack = {gem: 'rack', id: 'CVE-2099-0001', aliases: [], file: 'gems/rack/CVE-2099-0001.yml', title: 'Fixture', description: 'Fixture', url: null,
	date: '2099-01-01', score: 7.5, patched: ['>= 2.0.0'], unaffected: [], related: []};
const gems = new Map([['ruby:rack', {ecosystem: 'ruby', name: 'rack', version: '1.0.0', coordKey: 'ruby:rack'}]]);
const saveRuby = (cacheDir, at) => createCacheRepository(cacheDir).put('rubysec', 'advisory-db', {format: 1, fetchedAt: at, count: 1, gems: {rack: [rack]}}, {fetchedAt: at});

test('RubySec: a saved database older than --max-advisory-age is not used, offline or after a failed refresh', async () => {
	const cacheDir = dir('rubysec');
	const at = Date.now() - 2 * HOUR, consulted = [];
	saveRuby(cacheDir, at);
	assert.equal((await ruby.queryRubyAdvisories(gems, {cacheDir, offline: true, fetcher: noNetwork, onConsulted: (...args) => consulted.push(args)})).length, 1);
	assert.deepEqual(consulted.map(([dep, source, version, fetchedAt]) => [dep.name, source, version, fetchedAt]), [['rack', 'rubysec', '1.0.0', at]], 'consulted with the date of the data');
	assert.equal((await ruby.queryRubyAdvisories(gems, {cacheDir, fetcher: noNetwork})).length, 1, 'within its 4h lifetime, reused online');

	policy.setRefreshPolicy({maxAgeMs: HOUR});
	await assert.rejects(ruby.queryRubyAdvisories(gems, {cacheDir, offline: true, fetcher: noNetwork}), error => {
		assert.match(error.message, /^Saved Ruby advisory database/);
		assert.match(error.message, TOO_OLD);
		offlineNote(error, 'rubysec', 'too-old');
		return true;
	});
	let calls = 0;
	const warnings = [];
	await assert.rejects(ruby.queryRubyAdvisories(gems, {cacheDir, onWarning: w => warnings.push(w), fetcher: async () => { calls++; return new Response('', {status: 503}); }}), error => {
		assert.match(error.message, /HTTP 503/);
		assert.match(error.message, TOO_OLD);
		assert.equal(error.kind, undefined, 'online: a failure');
		return true;
	});
	assert.equal(calls, 1, 'online, a database within its lifetime but older than the bound is asked again');
	assert.deepEqual(warnings, [], 'no "copy of <date> was used" fallback');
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

test('CERT-FR: an index older than --max-advisory-age is not used, offline or after a failed refresh', async () => {
	const cacheDir = dir('certfr');
	saveCertFr(cacheDir, Date.now() - 2 * HOUR);
	const saved = await certfrLane(cacheDir, {offline: true, fetcher: noNetwork});
	assert.equal(saved.matches[0].cve.certfr?.length, 1, 'without the option, the saved index is read offline');
	assert.equal(saved.coverage[0].execution, 'completed');
	assert.ok(saved.coverage[0].fetchedAt < Date.now() - HOUR);
	let calls = 0;
	const counting = async () => { calls++; throw Error('network'); };
	const reused = await certfrLane(cacheDir, {offline: false, fetcher: counting});
	assert.equal(reused.matches[0].cve.certfr?.length, 1);
	assert.equal(calls, 0, 'within its 4h lifetime, the index is reused online');

	policy.setRefreshPolicy({maxAgeMs: HOUR});
	const direct = [{cve: {id: CERTFR_CVE}}];
	await certfr.enrichCertFr(direct, {cacheDir, offline: true});
	assert.equal(direct[0].cve.certfr, undefined, 'enrichCertFr offline does not apply a too-old index');
	for (const options of [{offline: true, fetcher: noNetwork}, {offline: false, fetcher: counting}]) {
		const empty = await certfrLane(dir('certfr-empty'), options);
		const refused = await certfrLane(cacheDir, options);
		assert.equal(refused.matches[0].cve.certfr, undefined);
		assert.equal(refused.coverage[0].execution, 'partial');
		assert.equal(refused.coverage[0].result, 'unavailable');
		assert.match(refused.coverage[0].reason, /Saved CERT-FR index/);
		assert.match(refused.coverage[0].reason, TOO_OLD);
		assert.match(refused.warnings[0].message, TOO_OLD);
		assert.equal(warningKind(refused.warnings[0]), warningKind(empty.warnings[0]), 'reported as when nothing is saved');
		assert.equal(refused.matches[0].cve.cveEvidence[0].certfrEvidence.status, 'unavailable');
		assert.match(refused.matches[0].cve.cveEvidence[0].certfrEvidence.reason, TOO_OLD);
		if (options.offline) {
			offlineNote(refused.coverage[0], 'certfr', 'too-old');
			offlineNote(refused.warnings[0], 'certfr', 'too-old');
			offlineNote(empty.warnings[0], 'certfr', 'missing');
		} else assert.equal(refused.warnings[0].savedData, undefined);
	}
	assert.ok(calls >= 1, 'online, an index within its lifetime but older than the bound is refreshed');
});

test('CERT-FR: saved hosted references older than --max-advisory-age are not replayed offline', async () => {
	const cacheDir = dir('certfr-targeted'), at = Date.now() - 2 * HOUR;
	createCacheRepository(cacheDir).put('catalogue', 'certfr-targeted', {entries: {[CERTFR_CVE]: {items: [{ref: 'CERTFR-2025-AVI-0001', kind: 'avis', title: 'Fixture'}], fetchedAt: at, stale: false}}}, {fetchedAt: at});
	const saved = await certfrLane(cacheDir, {offline: true, fetcher: noNetwork});
	assert.equal(saved.matches[0].cve.certfr?.length, 1);
	policy.setRefreshPolicy({maxAgeMs: HOUR});
	const refused = await certfrLane(cacheDir, {offline: true, fetcher: noNetwork});
	assert.equal(refused.matches[0].cve.certfr, undefined);
	assert.equal(refused.coverage[0].result, 'unavailable');
	assert.match(refused.coverage[0].reason, TOO_OLD);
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

test('RetireJS images: signatures older than --max-advisory-age are not used, offline or after a failed refresh', async () => {
	const cacheDir = dir('retire'), rootfs = imageRoot();
	saveSignatures(cacheDir, Date.now() - 2 * HOUR);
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
	const warmed = await retire.warmRetireSignatures({cacheDir, offline: true});
	assert.equal(warmed.ok, false);
	assert.match(warmed.error, TOO_OLD);
	assert.equal(await retire.ensureSignatures({cacheDir, offline: true}), false);
	for (const options of [{offline: true}, {fetcher: counting}]) {
		const refused = await collectImageJs(rootfs, {cacheDir, ...options});
		assert.equal(refused.deps.length, 0);
		assert.equal(refused.coverage.execution, 'not-run');
		assert.match(refused.coverage.reason, options.offline ? /^Saved RetireJS signatures/ : /^network; Saved RetireJS signatures/);
		assert.match(refused.warnings[0].message, TOO_OLD);
		const advisories = await assessImageJs(retireTarget(saved.deps), {cacheDir, imageRetire: true, ...options});
		assert.equal(advisories.matches.length, 0);
		assert.equal(advisories.coverage.execution, 'not-run');
		assert.match(advisories.warnings[0].message, TOO_OLD);
		if (options.offline) {
			for (const item of [refused.warnings[0], refused.coverage, advisories.warnings[0], advisories.coverage]) offlineNote(item, 'retire', 'too-old');
			assert.equal(warningKind(refused.warnings[0]), 'limit');
		} else {
			assert.equal(warningKind(refused.warnings[0]), 'failure');
			assert.equal(checkKind(advisories.coverage), 'failure');
		}
	}
	assert.ok(calls >= 1, 'online, signatures within their lifetime but older than the bound are asked again');
	assert.equal(await retire.ensureSignatures({cacheDir, fetcher: counting}), false, 'a failed refresh does not fall back to too-old signatures');
});

test('RetireJS sources: too-old signatures are reported offline, and cached results are bounded by their signatures', async () => {
	const cacheDir = path.dirname(retire.RETIRE_SIG_DIR), src = dir('retire-src');
	saveSignatures(cacheDir, Date.now() - 2 * DAY);
	assert.equal(await retire.ensureSignatures({offline: true}), true);
	const body = {data: []};
	retire.writeCache(src, body, Date.now() - 2 * DAY);
	assert.deepEqual(retire.readCache(src), body, 'without the option, a recent result is reused');
	policy.setRefreshPolicy({maxAgeMs: DAY});
	assert.equal(retire.readCache(src), null, 'a result computed with signatures older than the bound is not reused');
	const diag = {};
	assert.equal(await retire.runRetire(src, {offline: true, diag}), null);
	assert.equal(diag.error, undefined, 'offline, a limit of the replay, not a scan failure');
	assert.match(diag.savedData.message, /^Saved RetireJS signatures/);
	assert.match(diag.savedData.message, TOO_OLD);
	const scanned = await retire.scanWithRetireFull(src, {offline: true});
	assert.equal(scanned.error, null);
	assert.match(scanned.warning.message, TOO_OLD);
	offlineNote(scanned.warning, 'retire', 'too-old');
	assert.equal(warningKind(scanned.warning), 'limit');
});
