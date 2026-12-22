'use strict';
// --max-advisory-age (now an alias of --max-age) no longer sets any cached answer aside: read offline
// or used as the fallback of a failed refresh, saved data is used whatever its age and keeps its date
// (the verification judges whether its check counts). Online, the user's limit still makes the source
// asked again, a stable record reused past its lifetime included.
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

test('offline: an answer within its lifetime but older than --max-advisory-age is still served, dated', async () => {
	policy.setRefreshPolicy({maxAgeMs: HOUR});
	const response = await offlineKev(storeWith(2 * HOUR));
	assert.ok(response.ok);
	assert.ok(Math.abs(Date.parse(response.headers.get('x-fad-proxy-fetched-at')) - (Date.now() - 2 * HOUR)) < 60000, 'with the date of the saved answer');
});

test('offline: an answer past its lifetime and older than --max-advisory-age is served as dated stale data', async () => {
	policy.setRefreshPolicy({maxAgeMs: DAY});
	const response = await offlineKev(storeWith(10 * DAY));
	assert.equal(response.headers.get('x-fad-proxy'), 'stale');
	assert.ok(Math.abs(Date.parse(response.headers.get('x-fad-proxy-fetched-at')) - (Date.now() - 10 * DAY)) < 60000);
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

test('NVD offline: records and absences older than --max-advisory-age are still used', async () => {
	const dir = fs.mkdtempSync(path.join(root, 'nvd-offline-'));
	const id = 'CVE-2020-55502', absent = 'CVE-2020-55503', body = {id, published: '2020-01-01', modified: '2021-01-01', description: 'old', cwes: ['CWE-79']};
	nvd.writeCache(id, body, Date.now() - 30 * DAY, dir);
	nvd.writeCache(absent, null, Date.now() - 30 * DAY, dir);
	assert.deepEqual(nvd.readCache(id, true, dir), body);
	assert.equal(nvd.hasCachedAbsence(absent, {cacheDir: dir, offline: true}), true);
	policy.setRefreshPolicy({maxAgeMs: DAY});
	assert.deepEqual(nvd.readCache(id, true, dir), body, 'the bound does not set the record aside');
	assert.equal(nvd.hasCachedAbsence(absent, {cacheDir: dir, offline: true}), true, 'nor the remembered absence');
	const absences = [];
	const matches = [{cve: {id, severity: 'UNKNOWN'}}, {cve: {id: absent, severity: 'UNKNOWN'}}];
	await nvd.enrichMatches(matches, {offline: true, cacheDir: dir, onProgress() {}, onAbsent: x => absences.push(x)});
	assert.equal(matches[0].cve.description, 'old', 'the saved record enriches the finding');
	assert.ok(absences.some(x => (x?.cve?.id || x?.id || x) === absent || JSON.stringify(x).includes(absent)), 'the saved absence is stated');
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

test('KEV and EPSS offline: saved observations older than --max-advisory-age are still used, with their date', async () => {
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
	const record = require('../lib/freshness/record');
	record.begin();
	const {m, r} = await run();
	assert.equal(m.kev, true, 'the KEV catalogue saved 10 days ago is still used');
	assert.equal(m.epssPercentile, 0.9, 'the EPSS scores saved 10 days ago are still used');
	for (const source of ['kev', 'epss']) {
		const check = r.coverage.find(c => c.collector === source);
		assert.equal(check.execution, before.r.coverage.find(c => c.collector === source).execution, `${source}: as without the bound`);
		assert.equal(check.savedData, undefined);
	}
	assert.equal(record.scopes().find(x => x.source === 'kev')?.at, at, 'the KEV check is recorded with the date of the saved catalogue, for the verification');
});

test('MSRC: a saved index older than --max-advisory-age is still read offline, and the fallback of a failed refresh', async () => {
	const {createSource, NAMESPACE} = require('../lib/providers/msrc/data');
	const data = new Map(), repository = {get: (ns, key) => data.get(`${ns}:${key}`), put(ns, key, value) { data.set(`${ns}:${key}`, {value: structuredClone(value)}); }, delete: (ns, key) => data.delete(`${ns}:${key}`)};
	const entry = {ID: '2026-Nov', Alias: '2026-Nov', DocumentTitle: 'November', InitialReleaseDate: '2026-11-10T08:00:00Z', CurrentReleaseDate: '2026-11-10T08:00:00Z', CvrfUrl: 'https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/2026-Nov'};
	repository.put(NAMESPACE, 'index', {data: {value: [entry]}, origin: providers.resourceOrigin(), revision: null, fetchedAt: Date.now() - 10 * DAY, stale: false});
	assert.ok((await createSource({cacheRepository: repository, offline: true}).index()).data, 'without a bound, the saved index is read offline');
	policy.setRefreshPolicy({maxAgeMs: DAY});
	const offline = await createSource({cacheRepository: repository, offline: true}).index();
	assert.ok(offline.data, 'the bound does not set the saved index aside');
	assert.ok(!offline.issues.some(i => /max-advisory-age/.test(i)));
	assert.equal(offline.savedData, undefined);
	let asked = 0;
	const online = await createSource({cacheRepository: repository, fetchResource: async () => { asked++; return new Response('', {status: 503}); }}).index();
	assert.equal(asked, 1, 'online, the old index is asked again');
	assert.ok(online.data, 'and the saved index is the fallback of the failed refresh');
	assert.ok(online.issues.some(i => /503/.test(i)), 'the failed refresh is stated');
});
