'use strict';
// --max-advisory-age bounds every cached answer: fresh, used as a fallback, read offline, or a
// stable record reused past its lifetime. Offline, saved data older than the bound is no usable
// answer: the lookup is left as if nothing were saved, never used as current or undated.
const root = require('./helpers/isolated-cache')('max-advisory-age');
const {test, afterEach} = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const providers = require('../lib/providers');
const policy = require('../lib/cache/policy');
const {createSourceHealth} = require('../lib/scan/source-health');
const nvd = require('../lib/providers/nvd/enrich');

const HOUR = 3600000, DAY = 24 * HOUR;
let serial = 0;
function storeWith(ageMs, {ttlMs = 4 * HOUR} = {}) {
	const dir = path.join(root, `resources-${++serial}`);
	const store = require('../lib/cache/resource/sqlite-store').createCacheStore(dir);
	const body = Buffer.from(JSON.stringify({vulnerabilities: []}));
	store.put(providers.providerKey('kev', 'catalog', {}), body, {fetchedAt: Date.now() - ageMs, ttlMs, contentType: 'application/json', responseHeaders: {}, bytes: body.length});
	return store;
}
const offlineKev = store => providers.getResource('kev', 'catalog', {}, {offline: true, store});
afterEach(() => {
	providers.configureResourceRoute({proxyUrl: null, hosted: false, store: null, hostedStore: null, health: null, fetcher: null});
	policy.setRefreshPolicy({});
});

test('offline: an answer within its lifetime but older than --max-advisory-age is not used', async () => {
	policy.setRefreshPolicy({maxAgeMs: HOUR});
	await assert.rejects(offlineKev(storeWith(2 * HOUR)), /older than --max-advisory-age|no cached/);
});

test('offline: an answer past its lifetime and older than --max-advisory-age is not used as stale data either', async () => {
	policy.setRefreshPolicy({maxAgeMs: DAY});
	await assert.rejects(offlineKev(storeWith(10 * DAY)), /older than --max-advisory-age|no cached/);
});

test('offline: an answer past its lifetime within --max-advisory-age is served as dated stale data', async () => {
	policy.setRefreshPolicy({maxAgeMs: 30 * DAY});
	const health = createSourceHealth();
	providers.configureResourceRoute({health});
	const response = await offlineKev(storeWith(10 * DAY));
	assert.equal(response.headers.get('x-fad-proxy'), 'stale');
	assert.ok(Math.abs(Date.parse(response.headers.get('x-fad-proxy-fetched-at')) - (Date.now() - 10 * DAY)) < 60000);
	const stale = health.stale().find(s => s.id === 'kev');
	assert.ok(stale, 'the use of saved data past its lifetime is recorded with its date');
	assert.ok(Math.abs(stale.at - (Date.now() - 10 * DAY)) < 60000);
	assert.notEqual(stale.blocking, true, 'saved data read offline is a limit, not a failed refresh');
});

test('offline without --max-advisory-age still serves any saved answer', async () => {
	const response = await offlineKev(storeWith(400 * DAY));
	assert.equal(response.headers.get('x-fad-proxy'), 'stale');
});

test('NVD: a stable record is not reused online past --max-advisory-age', () => {
	const dir = fs.mkdtempSync(path.join(root, 'nvd-stable-'));
	const id = 'CVE-2020-55501', old = {id, published: '2020-01-01', modified: '2021-01-01', description: 'old'};
	nvd.writeCache(id, old, Date.now() - 30 * DAY, dir);
	assert.deepEqual(nvd.readCache(id, false, dir), old, 'without a bound, a stable record is reused');
	policy.setRefreshPolicy({maxAgeMs: DAY});
	assert.equal(nvd.readCache(id, false, dir), null, 'a stable record fetched 30 days ago is used under --max-advisory-age 1d');
});

test('NVD offline: records and absences older than --max-advisory-age are no usable answer', async () => {
	const dir = fs.mkdtempSync(path.join(root, 'nvd-offline-'));
	const id = 'CVE-2020-55502', absent = 'CVE-2020-55503', body = {id, published: '2020-01-01', modified: '2021-01-01', description: 'old', cwes: ['CWE-79']};
	nvd.writeCache(id, body, Date.now() - 30 * DAY, dir);
	nvd.writeCache(absent, null, Date.now() - 30 * DAY, dir);
	assert.deepEqual(nvd.readCache(id, true, dir), body);
	assert.equal(nvd.hasCachedAbsence(absent, {cacheDir: dir, offline: true}), true);
	policy.setRefreshPolicy({maxAgeMs: DAY});
	assert.equal(nvd.readCache(id, true, dir), null);
	assert.equal(nvd.hasCachedAbsence(absent, {cacheDir: dir, offline: true}), false);
	const evidence = [], absences = [];
	const matches = [{cve: {id, severity: 'UNKNOWN'}}, {cve: {id: absent, severity: 'UNKNOWN'}}];
	await nvd.enrichMatches(matches, {offline: true, cacheDir: dir, onProgress() {}, onAbsent: x => absences.push(x), onRecordEvidence: (x, e) => evidence.push([x, e])});
	assert.equal(matches[0].cve.description, undefined, 'a record older than the bound enriched the finding');
	assert.deepEqual(absences, []);
	for (const [, e] of evidence) { assert.equal(e.status, 'unavailable'); assert.match(e.reason, /offline/); }
});

test('OSV: a stable advisory detail is fetched again past --max-advisory-age', async t => {
	const {queryBatch} = require('../lib/providers/osv/query');
	const dir = fs.mkdtempSync(path.join(root, 'osv-stable-'));
	const realNow = Date.now;
	let shift = 0, details = 0;
	Date.now = () => realNow() + shift;
	t.after(() => { Date.now = realNow; });
	const fetcher = async (_url, opts) => {
		const req = JSON.parse(opts.body), headers = {'x-fad-proxy-fetched-at': new Date(Date.now()).toISOString()};
		if (req.type === 'packages') return Response.json({results: [{vulns: [{id: 'GHSA-test-5501'}]}]}, {headers});
		details++;
		return Response.json({id: 'GHSA-test-5501', published: '2020-01-01', modified: '2021-01-01', affected: []}, {headers});
	};
	const dep = {ecosystem: 'Maven', groupId: 'org.example', name: 'demo', version: '1.0'};
	const opts = {cacheDir: dir, fetcher, queryTtlMs: 0};
	providers.configureResourceRoute({proxyUrl: 'https://one.example', hosted: false, fetcher, store: null});
	await queryBatch([dep], opts);
	shift = 30 * DAY;
	await queryBatch([dep], opts);
	assert.equal(details, 1, 'without a bound, the stable detail is reused');
	policy.setRefreshPolicy({maxAgeMs: DAY});
	await queryBatch([dep], opts);
	assert.equal(details, 2, 'a stable detail fetched 30 days ago was reused under --max-advisory-age 1d');
});

test('KEV and EPSS offline: saved observations older than --max-advisory-age are no answer, and their lanes say so', async () => {
	const dir = fs.mkdtempSync(path.join(root, 'kev-epss-'));
	const repo = require('../lib/cache/repository').createCacheRepository(dir);
	const id = 'CVE-2024-55510', at = Date.now() - 10 * DAY;
	repo.put('catalogue', 'kev', {_fetchedAt: at, body: {byId: {[id]: {dateAdded: '2024-01-01', dueDate: '2024-02-01', ransomware: false}}}});
	repo.put('catalogue', 'epss', {meta: {fetchedAt: at}, entries: {[id]: {score: 0.5, percentile: 0.9}}});
	const {enrichArtifactFindings} = require('../lib/artifacts/enrichment');
	const run = async () => { const m = [{source: 'osv', cve: {id}}]; const r = await enrichArtifactFindings(m, {enrich: ['kev', 'epss'], offline: true, cacheDir: dir}); return {m: m[0].cve, r}; };
	const before = await run();
	assert.equal(before.m.kev, true);
	assert.equal(before.m.epssPercentile, 0.9);
	policy.setRefreshPolicy({maxAgeMs: DAY});
	const {m, r} = await run();
	assert.equal(m.kev, undefined, 'a KEV catalogue saved 10 days ago was used under --max-advisory-age 1d');
	assert.equal(m.epssPercentile, undefined, 'EPSS scores saved 10 days ago were used under --max-advisory-age 1d');
	for (const source of ['kev', 'epss']) assert.notEqual(r.coverage.find(c => c.collector === source).execution, 'completed', `${source} reported complete from data it refused`);
});

test('MSRC: a saved index older than --max-advisory-age is no answer offline and no fallback online', async () => {
	const {createSource, NAMESPACE} = require('../lib/providers/msrc/data');
	const data = new Map(), repository = {get: (ns, key) => data.get(`${ns}:${key}`), put(ns, key, value) { data.set(`${ns}:${key}`, {value: structuredClone(value)}); }, delete: (ns, key) => data.delete(`${ns}:${key}`)};
	const entry = {ID: '2026-Nov', Alias: '2026-Nov', DocumentTitle: 'November', InitialReleaseDate: '2026-11-10T08:00:00Z', CurrentReleaseDate: '2026-11-10T08:00:00Z', CvrfUrl: 'https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/2026-Nov'};
	repository.put(NAMESPACE, 'index', {data: {value: [entry]}, origin: providers.resourceOrigin(), revision: null, fetchedAt: Date.now() - 10 * DAY, stale: false});
	assert.ok((await createSource({cacheRepository: repository, offline: true}).index()).data, 'without a bound, the saved index is read offline');
	policy.setRefreshPolicy({maxAgeMs: DAY});
	const offline = await createSource({cacheRepository: repository, offline: true}).index();
	assert.equal(offline.data, null);
	assert.ok(offline.issues.some(i => /max-advisory-age/.test(i)));
	const online = await createSource({cacheRepository: repository, fetchResource: async () => new Response('', {status: 503})}).index();
	assert.equal(online.data, null, 'an index older than the bound was the fallback of a failed refresh');
});
